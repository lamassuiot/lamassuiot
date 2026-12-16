package services

import (
	"context"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
)

// racingDMSRepo reports the ID as free and then loses the insert to a concurrent create,
// which the storage engine reports as ErrDMSAlreadyExists with a nil DMS.
type racingDMSRepo struct {
	storage.DMSRepo
}

func (racingDMSRepo) SelectExists(context.Context, string) (bool, *models.DMS, error) {
	return false, nil, nil
}

func (racingDMSRepo) Insert(context.Context, *models.DMS) (*models.DMS, error) {
	return nil, errs.ErrDMSAlreadyExists
}

func TestCreateDMSReturnsAlreadyExistsWhenAConcurrentCreateWinsTheInsert(t *testing.T) {
	svc := NewDMSManagerService(DMSManagerBuilder{
		DMSStorage: racingDMSRepo{},
		Logger:     logrus.NewEntry(logrus.New()),
	})

	dms, err := svc.CreateDMS(context.Background(), services.CreateDMSInput{
		ID:   "racing-dms",
		Name: "Racing DMS",
		Settings: models.DMSSettings{
			IssuanceProfile: &models.IssuanceProfile{HonorSubject: true},
		},
	})

	assert.ErrorIs(t, err, errs.ErrDMSAlreadyExists)
	assert.Nil(t, dms)
}
