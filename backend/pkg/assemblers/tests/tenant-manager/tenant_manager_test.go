package tenantmanager

import (
	"context"
	"strings"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type tenantManagerClient struct {
	name string
	svc  services.TenantManagerService
}

func tenantManagerClients() []tenantManagerClient {
	return []tenantManagerClient{
		{name: "Service", svc: serverTest.TenantManager.Service},
		{name: "HttpSDK", svc: serverTest.TenantManager.HttpTenantManagerSDK},
	}
}

func TestCreateAndGetTenant(t *testing.T) {
	for _, client := range tenantManagerClients() {
		t.Run(client.name, func(t *testing.T) {
			name := "create-" + client.name

			created, err := client.svc.CreateTenant(context.Background(), services.CreateTenantInput{
				Name:        name,
				Description: "Planta de Bilbao",
			})
			require.NoError(t, err)
			assert.NotEmpty(t, created.ID)
			assert.Equal(t, name, created.Name)
			assert.Equal(t, "Planta de Bilbao", created.Description)
			assert.Equal(t, models.TenantActive, created.Status)
			assert.Equal(t, models.IsolationPooled, created.IsolationMode)
			assert.Equal(t, models.DefaultOrganizationID, created.OrganizationID)
			assert.Equal(t, models.DefaultInstanceID, created.InstanceID)

			got, err := client.svc.GetTenantByID(context.Background(), services.GetTenantByIDInput{ID: created.ID})
			require.NoError(t, err)
			assert.Equal(t, created.ID, got.ID)
			assert.Equal(t, name, got.Name)
			assert.Equal(t, "Planta de Bilbao", got.Description)
		})
	}
}

func TestUpdateTenant(t *testing.T) {
	for _, client := range tenantManagerClients() {
		t.Run(client.name, func(t *testing.T) {
			created, err := client.svc.CreateTenant(context.Background(), services.CreateTenantInput{
				Name: "update-" + client.name,
			})
			require.NoError(t, err)

			newName := "updated-" + client.name
			updated, err := client.svc.UpdateTenant(context.Background(), services.UpdateTenantInput{
				ID:          created.ID,
				Name:        newName,
				Description: "Planta de Vitoria-Gasteiz",
			})
			require.NoError(t, err)
			assert.Equal(t, created.ID, updated.ID)
			assert.Equal(t, newName, updated.Name)
			assert.Equal(t, "Planta de Vitoria-Gasteiz", updated.Description)
			assert.Equal(t, models.TenantActive, updated.Status)

			got, err := client.svc.GetTenantByID(context.Background(), services.GetTenantByIDInput{ID: created.ID})
			require.NoError(t, err)
			assert.Equal(t, newName, got.Name)
			assert.Equal(t, "Planta de Vitoria-Gasteiz", got.Description)
		})
	}
}

func TestUpdateTenantStatus(t *testing.T) {
	for _, client := range tenantManagerClients() {
		t.Run(client.name, func(t *testing.T) {
			created, err := client.svc.CreateTenant(context.Background(), services.CreateTenantInput{
				Name: "status-" + client.name,
			})
			require.NoError(t, err)

			suspended, err := client.svc.UpdateTenantStatus(context.Background(), services.UpdateTenantStatusInput{
				ID:        created.ID,
				NewStatus: models.TenantSuspended,
			})
			require.NoError(t, err)
			assert.Equal(t, models.TenantSuspended, suspended.Status)

			reactivated, err := client.svc.UpdateTenantStatus(context.Background(), services.UpdateTenantStatusInput{
				ID:        created.ID,
				NewStatus: models.TenantActive,
			})
			require.NoError(t, err)
			assert.Equal(t, models.TenantActive, reactivated.Status)

			_, err = client.svc.UpdateTenantStatus(context.Background(), services.UpdateTenantStatusInput{
				ID:        created.ID,
				NewStatus: models.TenantRestoring,
			})
			assert.ErrorIs(t, err, errs.ErrInvalidTenantStatusTransition)

			got, err := client.svc.GetTenantByID(context.Background(), services.GetTenantByIDInput{ID: created.ID})
			require.NoError(t, err)
			assert.Equal(t, models.TenantActive, got.Status)
		})
	}
}

func TestTenantErrors(t *testing.T) {
	for _, client := range tenantManagerClients() {
		t.Run(client.name, func(t *testing.T) {
			_, err := client.svc.CreateTenant(context.Background(), services.CreateTenantInput{
				Description: "sin nombre",
			})
			assert.ErrorIs(t, err, errs.ErrValidateBadRequest, "a tenant needs a name")

			_, err = client.svc.CreateTenant(context.Background(), services.CreateTenantInput{
				Name: strings.Repeat("a", 81),
			})
			assert.ErrorIs(t, err, errs.ErrValidateBadRequest, "a tenant name has at most 80 characters")

			_, err = client.svc.GetTenantByID(context.Background(), services.GetTenantByIDInput{
				ID: "00000000-0000-0000-0000-00000000ffff",
			})
			assert.ErrorIs(t, err, errs.ErrTenantNotFound)
		})
	}
}

func TestListTenantsFilteredByName(t *testing.T) {
	for _, client := range tenantManagerClients() {
		t.Run(client.name, func(t *testing.T) {
			wanted, err := client.svc.CreateTenant(context.Background(), services.CreateTenantInput{
				Name: "list-wanted-" + client.name,
			})
			require.NoError(t, err)

			_, err = client.svc.CreateTenant(context.Background(), services.CreateTenantInput{
				Name: "list-other-" + client.name,
			})
			require.NoError(t, err)

			found := []models.Tenant{}
			_, err = client.svc.GetTenants(context.Background(), services.GetTenantsInput{
				ListInput: resources.ListInput[models.Tenant]{
					QueryParameters: &resources.QueryParameters{
						Filters: []resources.FilterOption{
							{Field: "name", FilterOperation: resources.StringEqual, Value: wanted.Name},
						},
					},
					ExhaustiveRun: true,
					ApplyFunc: func(tenant models.Tenant) {
						found = append(found, tenant)
					},
				},
			})
			require.NoError(t, err)
			require.Len(t, found, 1)
			assert.Equal(t, wanted.ID, found[0].ID)
		})
	}
}
