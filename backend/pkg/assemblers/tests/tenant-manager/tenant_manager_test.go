package tenantmanager

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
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

func TestUpdateTenantStatusTransitions(t *testing.T) {
	statuses := []models.TenantStatus{models.TenantActive, models.TenantSuspended, models.TenantDeleted, models.TenantRestoring}
	pathFromActive := map[models.TenantStatus][]models.TenantStatus{
		models.TenantActive:    {},
		models.TenantSuspended: {models.TenantSuspended},
		models.TenantDeleted:   {models.TenantDeleted},
		models.TenantRestoring: {models.TenantDeleted, models.TenantRestoring},
	}
	allowed := map[models.TenantStatus][]models.TenantStatus{
		models.TenantActive:    {models.TenantSuspended, models.TenantDeleted},
		models.TenantSuspended: {models.TenantActive, models.TenantDeleted},
		models.TenantDeleted:   {models.TenantRestoring},
		models.TenantRestoring: {models.TenantSuspended},
	}

	for _, client := range tenantManagerClients() {
		for _, from := range statuses {
			for _, to := range statuses {
				t.Run(fmt.Sprintf("%s/%s-to-%s", client.name, from, to), func(t *testing.T) {
					created, err := client.svc.CreateTenant(context.Background(), services.CreateTenantInput{
						Name: fmt.Sprintf("transition-%s-%s-%s", client.name, from, to),
					})
					require.NoError(t, err)

					for _, step := range pathFromActive[from] {
						_, err := client.svc.UpdateTenantStatus(context.Background(), services.UpdateTenantStatusInput{ID: created.ID, NewStatus: step})
						require.NoError(t, err)
					}
					before, err := client.svc.GetTenantByID(context.Background(), services.GetTenantByIDInput{ID: created.ID})
					require.NoError(t, err)
					require.Equal(t, from, before.Status)

					_, err = client.svc.UpdateTenantStatus(context.Background(), services.UpdateTenantStatusInput{ID: created.ID, NewStatus: to})

					after, getErr := client.svc.GetTenantByID(context.Background(), services.GetTenantByIDInput{ID: created.ID})
					require.NoError(t, getErr)

					if slices.Contains(allowed[from], to) {
						require.NoError(t, err)
						assert.Equal(t, to, after.Status)
						switch to {
						case models.TenantDeleted:
							assert.NotNil(t, after.DeletedAt, "a deleted tenant records when it was deleted")
						case models.TenantRestoring:
							assert.Nil(t, after.DeletedAt, "a restored tenant forgets when it was deleted")
						}
						return
					}

					assert.ErrorIs(t, err, errs.ErrInvalidTenantStatusTransition)
					assert.Equal(t, before.Status, after.Status, "a rejected transition leaves the status as it was")
					assert.Equal(t, before.DeletedAt == nil, after.DeletedAt == nil, "a rejected transition leaves deleted_at as it was")
					assert.True(t, before.UpdatedAt.Equal(after.UpdatedAt), "a rejected transition leaves updated_at as it was")
				})
			}
		}
	}
}

func TestConcurrentStatusChangesFollowTheLifecycle(t *testing.T) {
	for _, client := range tenantManagerClients() {
		t.Run(client.name, func(t *testing.T) {
			for i := range 20 {
				created, err := client.svc.CreateTenant(context.Background(), services.CreateTenantInput{
					Name: fmt.Sprintf("concurrent-%s-%d", client.name, i),
				})
				require.NoError(t, err)

				var wg sync.WaitGroup
				var deleteErr error
				wg.Add(2)
				go func() {
					defer wg.Done()
					_, deleteErr = client.svc.UpdateTenantStatus(context.Background(), services.UpdateTenantStatusInput{ID: created.ID, NewStatus: models.TenantDeleted})
				}()
				go func() {
					defer wg.Done()
					_, _ = client.svc.UpdateTenantStatus(context.Background(), services.UpdateTenantStatusInput{ID: created.ID, NewStatus: models.TenantSuspended})
				}()
				wg.Wait()

				require.NoError(t, deleteErr, "deleting is allowed from both ACTIVE and SUSPENDED")
				got, err := client.svc.GetTenantByID(context.Background(), services.GetTenantByIDInput{ID: created.ID})
				require.NoError(t, err)
				assert.Equal(t, models.TenantDeleted, got.Status, "a suspension must never overwrite a deletion")
			}
		})
	}
}

func TestRenamingATenantKeepsAConcurrentSuspension(t *testing.T) {
	for _, client := range tenantManagerClients() {
		t.Run(client.name, func(t *testing.T) {
			for i := range 20 {
				created, err := client.svc.CreateTenant(context.Background(), services.CreateTenantInput{
					Name: fmt.Sprintf("rename-%s-%d", client.name, i),
				})
				require.NoError(t, err)

				newName := fmt.Sprintf("renamed-%s-%d", client.name, i)
				var wg sync.WaitGroup
				var renameErr, suspendErr error
				wg.Add(2)
				go func() {
					defer wg.Done()
					_, renameErr = client.svc.UpdateTenant(context.Background(), services.UpdateTenantInput{ID: created.ID, Name: newName})
				}()
				go func() {
					defer wg.Done()
					_, suspendErr = client.svc.UpdateTenantStatus(context.Background(), services.UpdateTenantStatusInput{ID: created.ID, NewStatus: models.TenantSuspended})
				}()
				wg.Wait()

				require.NoError(t, renameErr)
				require.NoError(t, suspendErr)
				got, err := client.svc.GetTenantByID(context.Background(), services.GetTenantByIDInput{ID: created.ID})
				require.NoError(t, err)
				assert.Equal(t, newName, got.Name)
				assert.Equal(t, models.TenantSuspended, got.Status, "a rename must never overwrite a suspension")
			}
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
