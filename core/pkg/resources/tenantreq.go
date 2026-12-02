package resources

import "github.com/lamassuiot/lamassuiot/v4/core/pkg/models"

type CreateTenantBody struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

type UpdateTenantBody struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

type UpdateTenantStatusBody struct {
	Status models.TenantStatus `json:"status"`
}
