package services

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/keypolicy"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// memCryptoProfileRepo is an in-memory storage.CryptoProfileRepo.
type memCryptoProfileRepo struct {
	mu    sync.Mutex
	rows  map[string]models.CryptoProfile
	inUse map[string]bool
}

var _ storage.CryptoProfileRepo = (*memCryptoProfileRepo)(nil)

func newMemCryptoProfileRepo() *memCryptoProfileRepo {
	return &memCryptoProfileRepo{rows: map[string]models.CryptoProfile{}, inUse: map[string]bool{}}
}

func (r *memCryptoProfileRepo) SelectAll(_ context.Context, req storage.StorageListRequest[models.CryptoProfile]) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range r.rows {
		if req.ApplyFunc != nil {
			req.ApplyFunc(p)
		}
	}
	return "", nil
}

func (r *memCryptoProfileRepo) SelectExistsByID(_ context.Context, id string) (bool, *models.CryptoProfile, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.rows[id]
	if !ok {
		return false, nil, nil
	}
	return true, &p, nil
}

func (r *memCryptoProfileRepo) nameTaken(name, except string) bool {
	for id, p := range r.rows {
		if p.Name == name && id != except {
			return true
		}
	}
	return false
}

func (r *memCryptoProfileRepo) Insert(_ context.Context, p *models.CryptoProfile) (*models.CryptoProfile, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.nameTaken(p.Name, "") {
		return nil, errs.ErrCryptoProfileNameExists
	}
	r.rows[p.ID] = *p
	return p, nil
}

func (r *memCryptoProfileRepo) Update(_ context.Context, p *models.CryptoProfile) (*models.CryptoProfile, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.rows[p.ID]; !ok {
		return nil, errs.ErrCryptoProfileNotFound
	}
	if r.nameTaken(p.Name, p.ID) {
		return nil, errs.ErrCryptoProfileNameExists
	}
	r.rows[p.ID] = *p
	return p, nil
}

func (r *memCryptoProfileRepo) Delete(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.rows[id]; !ok {
		return errs.ErrCryptoProfileNotFound
	}
	if r.inUse[id] {
		return errs.ErrCryptoProfileInUse
	}
	delete(r.rows, id)
	return nil
}

func newTestKMSWithProfiles(t *testing.T, restricted []models.AlgorithmRule, profiles storage.CryptoProfileRepo) services.KMSService {
	t.Helper()
	logger := logrus.New()
	logger.SetOutput(io.Discard)
	svc, err := NewKMSService(KMSServiceBuilder{Logger: logrus.NewEntry(logger), KMSStorage: newMemKMSRepo(),
		CryptoEngines:        map[string]*Engine{"e1": {Default: true, Service: newWideSpy()}},
		RestrictedAlgorithms: restricted, CryptoProfileStorage: profiles})
	require.NoError(t, err)
	return svc
}

func TestCryptoProfileCreateValidates(t *testing.T) {
	svc := newTestKMSWithProfiles(t, nil, newMemCryptoProfileRepo())
	ctx := context.Background()

	_, err := svc.CreateCryptoProfile(ctx, services.CreateCryptoProfileInput{Name: "bad",
		AllowedAlgorithms: []models.AlgorithmRule{{Algorithm: "RSA", MinSize: 3072, Sizes: []int{4096}}}})
	assert.True(t, errors.Is(err, errs.ErrInvalidCryptoRule), err)

	_, err = svc.CreateCryptoProfile(ctx, services.CreateCryptoProfileInput{Name: " ",
		AllowedAlgorithms: []models.AlgorithmRule{{Algorithm: "RSA"}}})
	assert.True(t, errors.Is(err, errs.ErrValidateBadRequest), err)
}

func TestCryptoProfileReportsBlockedRules(t *testing.T) {
	svc := newTestKMSWithProfiles(t, keypolicy.DefaultRestricted(), newMemCryptoProfileRepo())
	ctx := context.Background()

	p, err := svc.CreateCryptoProfile(ctx, services.CreateCryptoProfileInput{Name: "any-rsa", Description: "d",
		AllowedAlgorithms: []models.AlgorithmRule{{Algorithm: "RSA"}, {Algorithm: "ECDSA", MinSize: 384}}})
	require.NoError(t, err)
	assert.NotEmpty(t, p.ID)
	assert.Equal(t, []models.AlgorithmRule{{Algorithm: "RSA"}}, p.BlockedRules)

	got, err := svc.GetCryptoProfile(ctx, services.GetCryptoProfileInput{ID: p.ID})
	require.NoError(t, err)
	assert.Equal(t, []models.AlgorithmRule{{Algorithm: "RSA"}}, got.BlockedRules)

	var listed []models.CryptoProfile
	_, err = svc.GetCryptoProfiles(ctx, services.GetCryptoProfilesInput{ListInput: resources.ListInput[models.CryptoProfile]{ExhaustiveRun: true, ApplyFunc: func(p models.CryptoProfile) {
		listed = append(listed, p)
	}}})
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.Equal(t, []models.AlgorithmRule{{Algorithm: "RSA"}}, listed[0].BlockedRules)
}

func TestCryptoProfileGetUpdateDelete(t *testing.T) {
	repo := newMemCryptoProfileRepo()
	svc := newTestKMSWithProfiles(t, nil, repo)
	ctx := context.Background()

	_, err := svc.GetCryptoProfile(ctx, services.GetCryptoProfileInput{ID: "missing"})
	assert.True(t, errors.Is(err, errs.ErrCryptoProfileNotFound), err)

	p, err := svc.CreateCryptoProfile(ctx, services.CreateCryptoProfileInput{Name: "iot",
		AllowedAlgorithms: []models.AlgorithmRule{{Algorithm: "ECDSA", MinSize: 384}}})
	require.NoError(t, err)
	time.Sleep(2 * time.Millisecond)

	u, err := svc.UpdateCryptoProfile(ctx, services.UpdateCryptoProfileInput{ID: p.ID, Name: "iot",
		AllowedAlgorithms: []models.AlgorithmRule{{Algorithm: "ECDSA", Sizes: []int{521}}}})
	require.NoError(t, err)
	assert.Equal(t, []models.AlgorithmRule{{Algorithm: "ECDSA", Sizes: []int{521}}}, u.AllowedAlgorithms)
	assert.True(t, u.UpdatedAt.After(p.UpdatedAt))
	assert.Equal(t, p.CreatedAt, u.CreatedAt)

	_, err = svc.UpdateCryptoProfile(ctx, services.UpdateCryptoProfileInput{ID: "missing", Name: "x"})
	assert.True(t, errors.Is(err, errs.ErrCryptoProfileNotFound), err)

	repo.inUse[p.ID] = true
	assert.True(t, errors.Is(svc.DeleteCryptoProfile(ctx, services.DeleteCryptoProfileInput{ID: p.ID}), errs.ErrCryptoProfileInUse))
	repo.inUse[p.ID] = false
	require.NoError(t, svc.DeleteCryptoProfile(ctx, services.DeleteCryptoProfileInput{ID: p.ID}))
}
