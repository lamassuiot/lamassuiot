package services

import (
	"context"
	"time"
	"unicode/utf8"
	"uuid"

	"github.com/go-playground/validator/v10"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/sirupsen/logrus"
)

var tenantManagerValidate *validator.Validate

const (
	maxTenantNameLength        = 80
	maxTenantDescriptionLength = 240
)

type TenantManagerMiddleware func(services.TenantManagerService) services.TenantManagerService

type TenantManagerServiceBackend struct {
	tenantsStorage storage.ControlPlaneTenantRepo
	service        services.TenantManagerService
	logger         *logrus.Entry
}

type TenantManagerBuilder struct {
	Logger         *logrus.Entry
	TenantsStorage storage.ControlPlaneTenantRepo
}

func NewTenantManagerService(builder TenantManagerBuilder) services.TenantManagerService {
	tenantManagerValidate = validator.New()
	svc := &TenantManagerServiceBackend{
		tenantsStorage: builder.TenantsStorage,
		logger:         builder.Logger,
	}

	svc.service = svc
	return svc
}

func (svc *TenantManagerServiceBackend) SetService(service services.TenantManagerService) {
	svc.service = service
}

func (svc *TenantManagerServiceBackend) GetTenants(ctx context.Context, input services.GetTenantsInput) (string, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	lFunc.Debugf("getting all tenants")
	return svc.tenantsStorage.SelectAll(ctx, storage.StorageListRequest[models.Tenant]{
		ExhaustiveRun: input.ExhaustiveRun,
		ApplyFunc:     input.ApplyFunc,
		QueryParams:   input.QueryParameters,
		ExtraOpts:     nil,
	})
}

func (svc *TenantManagerServiceBackend) GetTenantByID(ctx context.Context, input services.GetTenantByIDInput) (*models.Tenant, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := tenantManagerValidate.Struct(input)
	if err != nil {
		lFunc.Errorf("struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	lFunc.Debugf("getting tenant '%s'", input.ID)
	return svc.verifyTenantExists(ctx, lFunc, input.ID)
}

func (svc *TenantManagerServiceBackend) CreateTenant(ctx context.Context, input services.CreateTenantInput) (*models.Tenant, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := tenantManagerValidate.Struct(input)
	if err != nil {
		lFunc.Errorf("struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	if err := validateTenantTexts(lFunc, input.Name, input.Description); err != nil {
		return nil, err
	}

	tenantID := uuid.NewV7().String()

	now := time.Now()
	tenant := &models.Tenant{
		ID:             tenantID,
		OrganizationID: models.DefaultOrganizationID,
		InstanceID:     models.DefaultInstanceID,
		Name:           input.Name,
		Description:    input.Description,
		Status:         models.TenantActive,
		IsolationMode:  models.IsolationPooled,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if err := tenant.Validate(); err != nil {
		lFunc.Errorf("invalid tenant: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	lFunc.Debugf("creating tenant '%s'", tenantID)
	tenant, err = svc.tenantsStorage.Insert(ctx, tenant)
	if err != nil {
		lFunc.Errorf("could not insert tenant '%s' in storage engine: %s", tenantID, err)
		return nil, err
	}

	lFunc.Infof("tenant '%s' created successfully", tenantID)
	return tenant, nil
}

func (svc *TenantManagerServiceBackend) UpdateTenant(ctx context.Context, input services.UpdateTenantInput) (*models.Tenant, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := tenantManagerValidate.Struct(input)
	if err != nil {
		lFunc.Errorf("struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	if err := validateTenantTexts(lFunc, input.Name, input.Description); err != nil {
		return nil, err
	}

	tenant, err := svc.verifyTenantExists(ctx, lFunc, input.ID)
	if err != nil {
		return nil, err
	}

	tenant.Name = input.Name
	tenant.Description = input.Description
	tenant.UpdatedAt = time.Now()

	lFunc.Debugf("updating tenant '%s'", input.ID)
	tenant, err = svc.tenantsStorage.Update(ctx, tenant)
	if err != nil {
		lFunc.Errorf("could not update tenant '%s' in storage engine: %s", input.ID, err)
		return nil, err
	}

	lFunc.Infof("tenant '%s' updated successfully", input.ID)
	return tenant, nil
}

func (svc *TenantManagerServiceBackend) UpdateTenantStatus(ctx context.Context, input services.UpdateTenantStatusInput) (*models.Tenant, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := tenantManagerValidate.Struct(input)
	if err != nil {
		lFunc.Errorf("struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	tenant, err := svc.verifyTenantExists(ctx, lFunc, input.ID)
	if err != nil {
		return nil, err
	}

	currentStatus := tenant.Status
	tenant.Status = input.NewStatus
	if err := tenant.Validate(); err != nil {
		lFunc.Errorf("invalid tenant status: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	if !models.CanTransitionTenantStatus(currentStatus, input.NewStatus) {
		lFunc.Errorf("tenant '%s' cannot change from %s to %s", input.ID, currentStatus, input.NewStatus)
		return nil, errs.ErrInvalidTenantStatusTransition
	}

	now := time.Now()
	switch input.NewStatus {
	case models.TenantDeleted:
		tenant.DeletedAt = &now
	case models.TenantRestoring:
		tenant.DeletedAt = nil
	}
	tenant.UpdatedAt = now

	lFunc.Debugf("updating tenant '%s' status from %s to %s", input.ID, currentStatus, input.NewStatus)
	tenant, err = svc.tenantsStorage.Update(ctx, tenant)
	if err != nil {
		lFunc.Errorf("could not update tenant '%s' status in storage engine: %s", input.ID, err)
		return nil, err
	}

	lFunc.Infof("tenant '%s' status updated to %s", input.ID, input.NewStatus)
	return tenant, nil
}

func validateTenantTexts(lFunc *logrus.Entry, name string, description string) error {
	if utf8.RuneCountInString(name) > maxTenantNameLength {
		lFunc.Errorf("tenant name is longer than %d characters", maxTenantNameLength)
		return errs.ErrValidateBadRequest
	}
	if utf8.RuneCountInString(description) > maxTenantDescriptionLength {
		lFunc.Errorf("tenant description is longer than %d characters", maxTenantDescriptionLength)
		return errs.ErrValidateBadRequest
	}
	return nil
}

func (svc *TenantManagerServiceBackend) verifyTenantExists(ctx context.Context, lFunc *logrus.Entry, tenantID string) (*models.Tenant, error) {
	lFunc.Debugf("checking if tenant '%s' exists", tenantID)
	exists, tenant, err := svc.tenantsStorage.SelectByID(ctx, tenantID)
	if err != nil {
		lFunc.Errorf("could not verify tenant existence: %s", err)
		return nil, err
	}
	if !exists {
		lFunc.Errorf("tenant '%s' does not exist", tenantID)
		return nil, errs.ErrTenantNotFound
	}
	return tenant, nil
}
