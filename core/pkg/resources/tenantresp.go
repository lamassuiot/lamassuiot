package resources

import "github.com/lamassuiot/lamassuiot/v4/core/pkg/models"

type GetTenantsResponse struct {
	IterableList[models.Tenant]
}
