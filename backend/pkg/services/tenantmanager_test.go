package services

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/go-playground/validator/v10"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	coreservices "github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

type tenantsRepo struct {
	storage.ControlPlaneTenantRepo
	tenants   map[string]models.Tenant
	inserts   int
	updates   int
	insertErr error
}

func (repo *tenantsRepo) SelectByID(_ context.Context, id string) (bool, *models.Tenant, error) {
	tenant, ok := repo.tenants[id]
	if !ok {
		return false, nil, nil
	}
	return true, &tenant, nil
}

func (repo *tenantsRepo) Insert(_ context.Context, tenant *models.Tenant) (*models.Tenant, error) {
	if repo.insertErr != nil {
		return nil, repo.insertErr
	}
	repo.inserts++
	repo.tenants[tenant.ID] = *tenant
	return tenant, nil
}

func (repo *tenantsRepo) Update(_ context.Context, tenant *models.Tenant) (*models.Tenant, error) {
	repo.updates++
	repo.tenants[tenant.ID] = *tenant
	return tenant, nil
}

func (repo *tenantsRepo) UpdateWith(_ context.Context, id string, fn func(tenant *models.Tenant) error) (*models.Tenant, error) {
	tenant, ok := repo.tenants[id]
	if !ok {
		return nil, errs.ErrTenantNotFound
	}
	if err := fn(&tenant); err != nil {
		return nil, err
	}
	repo.updates++
	repo.tenants[id] = tenant
	return &tenant, nil
}

func newTenantManagerFixture(t *testing.T) (*TenantManagerServiceBackend, *tenantsRepo) {
	t.Helper()
	previous := tenantManagerValidate
	tenantManagerValidate = validator.New()
	t.Cleanup(func() { tenantManagerValidate = previous })

	deletedAt := time.Now().Add(-time.Hour)
	repo := &tenantsRepo{tenants: map[string]models.Tenant{
		"tenant-active": {
			ID: "tenant-active", OrganizationID: models.DefaultOrganizationID, InstanceID: models.DefaultInstanceID,
			Name: "Active", Description: "Old description", Status: models.TenantActive, IsolationMode: models.IsolationPooled,
		},
		"tenant-deleted": {
			ID: "tenant-deleted", OrganizationID: models.DefaultOrganizationID, InstanceID: models.DefaultInstanceID,
			Name: "Deleted", Status: models.TenantDeleted, IsolationMode: models.IsolationPooled, DeletedAt: &deletedAt,
		},
	}}
	logger := logrus.New()
	logger.SetOutput(io.Discard)
	svc := &TenantManagerServiceBackend{tenantsStorage: repo, logger: logrus.NewEntry(logger)}
	svc.service = svc
	return svc, repo
}

func TestCreateTenantGeneratesTheID(t *testing.T) {
	svc, repo := newTenantManagerFixture(t)

	tenant, err := svc.CreateTenant(context.Background(), coreservices.CreateTenantInput{
		Name: "North Plant", Description: "Acme production site",
	})
	require.NoError(t, err)

	require.NotEmpty(t, tenant.ID)
	require.Equal(t, models.TenantActive, tenant.Status)
	require.Equal(t, models.IsolationPooled, tenant.IsolationMode)
	require.Equal(t, models.DefaultOrganizationID, tenant.OrganizationID)
	require.Equal(t, models.DefaultInstanceID, tenant.InstanceID)
	require.False(t, tenant.CreatedAt.IsZero())
	require.Equal(t, 1, repo.inserts)
}

func TestCreateTenantRejectsInvalidInput(t *testing.T) {
	inputs := map[string]coreservices.CreateTenantInput{
		"missing name":         {},
		"name too long":        {Name: strings.Repeat("a", 81)},
		"description too long": {Name: "North Plant", Description: strings.Repeat("a", 241)},
	}
	for name, input := range inputs {
		t.Run(name, func(t *testing.T) {
			svc, repo := newTenantManagerFixture(t)

			_, err := svc.CreateTenant(context.Background(), input)
			require.ErrorIs(t, err, errs.ErrValidateBadRequest)
			require.Zero(t, repo.inserts)
		})
	}
}

func TestCreateTenantCountsCharactersNotBytes(t *testing.T) {
	svc, _ := newTenantManagerFixture(t)

	_, err := svc.CreateTenant(context.Background(), coreservices.CreateTenantInput{
		Name: strings.Repeat("ñ", 80),
	})
	require.NoError(t, err)
}

func TestCreateTenantReturnsTheStorageError(t *testing.T) {
	svc, repo := newTenantManagerFixture(t)
	repo.insertErr = errs.ErrTenantAlreadyExists

	_, err := svc.CreateTenant(context.Background(), coreservices.CreateTenantInput{
		Name: "Active",
	})
	require.ErrorIs(t, err, errs.ErrTenantAlreadyExists)
}

func TestGetTenantByIDReturnsNotFoundForAnUnknownTenant(t *testing.T) {
	svc, _ := newTenantManagerFixture(t)

	_, err := svc.GetTenantByID(context.Background(), coreservices.GetTenantByIDInput{ID: "tenant-unknown"})
	require.ErrorIs(t, err, errs.ErrTenantNotFound)
}

func TestUpdateTenantReplacesNameAndDescription(t *testing.T) {
	svc, repo := newTenantManagerFixture(t)

	_, err := svc.UpdateTenant(context.Background(), coreservices.UpdateTenantInput{ID: "tenant-active", Name: "Active renamed"})
	require.NoError(t, err)

	stored := repo.tenants["tenant-active"]
	require.Equal(t, "Active renamed", stored.Name)
	require.Empty(t, stored.Description)
	require.False(t, stored.UpdatedAt.IsZero())
}

func TestUpdateTenantReturnsNotFoundForAnUnknownTenant(t *testing.T) {
	svc, repo := newTenantManagerFixture(t)

	_, err := svc.UpdateTenant(context.Background(), coreservices.UpdateTenantInput{ID: "tenant-unknown", Name: "Unknown"})
	require.ErrorIs(t, err, errs.ErrTenantNotFound)
	require.Zero(t, repo.updates)
}

func TestUpdateTenantStatusFollowsTheLifecycle(t *testing.T) {
	svc, repo := newTenantManagerFixture(t)

	tenant, err := svc.UpdateTenantStatus(context.Background(), coreservices.UpdateTenantStatusInput{ID: "tenant-active", NewStatus: models.TenantSuspended})
	require.NoError(t, err)
	require.Equal(t, models.TenantSuspended, tenant.Status)
	require.Nil(t, repo.tenants["tenant-active"].DeletedAt)
}

func TestDeletingATenantSetsDeletedAt(t *testing.T) {
	svc, repo := newTenantManagerFixture(t)

	_, err := svc.UpdateTenantStatus(context.Background(), coreservices.UpdateTenantStatusInput{ID: "tenant-active", NewStatus: models.TenantDeleted})
	require.NoError(t, err)
	require.NotNil(t, repo.tenants["tenant-active"].DeletedAt)
}

func TestRestoringATenantClearsDeletedAt(t *testing.T) {
	svc, repo := newTenantManagerFixture(t)

	_, err := svc.UpdateTenantStatus(context.Background(), coreservices.UpdateTenantStatusInput{ID: "tenant-deleted", NewStatus: models.TenantRestoring})
	require.NoError(t, err)
	require.Equal(t, models.TenantRestoring, repo.tenants["tenant-deleted"].Status)
	require.Nil(t, repo.tenants["tenant-deleted"].DeletedAt)
}

func TestUpdateTenantStatusRejectsATransitionOutOfTheLifecycle(t *testing.T) {
	svc, repo := newTenantManagerFixture(t)

	_, err := svc.UpdateTenantStatus(context.Background(), coreservices.UpdateTenantStatusInput{ID: "tenant-deleted", NewStatus: models.TenantActive})
	require.ErrorIs(t, err, errs.ErrInvalidTenantStatusTransition)
	require.Zero(t, repo.updates)
	require.Equal(t, models.TenantDeleted, repo.tenants["tenant-deleted"].Status)
}

func TestUpdateTenantStatusRejectsAnUnknownStatus(t *testing.T) {
	svc, repo := newTenantManagerFixture(t)

	_, err := svc.UpdateTenantStatus(context.Background(), coreservices.UpdateTenantStatusInput{ID: "tenant-active", NewStatus: "PAUSED"})
	require.ErrorIs(t, err, errs.ErrValidateBadRequest)
	require.Zero(t, repo.updates)
}
