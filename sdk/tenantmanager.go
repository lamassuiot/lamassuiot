package sdk

import (
	"context"
	"net/http"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
)

type httpTenantManagerClient struct {
	restClient
}

func NewHttpTenantManagerClient(client *http.Client, url string) services.TenantManagerService {
	baseURL := url
	return &httpTenantManagerClient{
		httpClient: client,
		baseUrl:    baseURL,
	}
}

func (cli *httpTenantManagerClient) GetTenants(ctx context.Context, input services.GetTenantsInput) (string, error) {
	path := "/v1/tenants"
	return cli.iterGet[models.Tenant, *resources.GetTenantsResponse](ctx, path, input.ExhaustiveRun, input.QueryParameters, input.ApplyFunc, map[int][]error{})
}

func (cli *httpTenantManagerClient) GetTenantByID(ctx context.Context, input services.GetTenantByIDInput) (*models.Tenant, error) {
	response, err := cli.get[models.Tenant](ctx, "/v1/tenants/"+input.ID, nil, map[int][]error{
		404: {errs.ErrTenantNotFound},
	})
	if err != nil {
		return nil, err
	}

	return &response, nil
}

func (cli *httpTenantManagerClient) CreateTenant(ctx context.Context, input services.CreateTenantInput) (*models.Tenant, error) {
	response, err := cli.post[*models.Tenant](ctx, "/v1/tenants", resources.CreateTenantBody{
		Name:        input.Name,
		Description: input.Description,
	}, map[int][]error{
		400: {errs.ErrValidateBadRequest},
		409: {errs.ErrTenantAlreadyExists},
	})
	if err != nil {
		return nil, err
	}

	return response, nil
}

func (cli *httpTenantManagerClient) UpdateTenant(ctx context.Context, input services.UpdateTenantInput) (*models.Tenant, error) {
	response, err := cli.put[*models.Tenant](ctx, "/v1/tenants/"+input.ID, resources.UpdateTenantBody{
		Name:        input.Name,
		Description: input.Description,
	}, map[int][]error{
		400: {errs.ErrValidateBadRequest},
		404: {errs.ErrTenantNotFound},
		409: {errs.ErrTenantAlreadyExists},
	})
	if err != nil {
		return nil, err
	}

	return response, nil
}

func (cli *httpTenantManagerClient) UpdateTenantStatus(ctx context.Context, input services.UpdateTenantStatusInput) (*models.Tenant, error) {
	response, err := cli.put[*models.Tenant](ctx, "/v1/tenants/"+input.ID+"/status", resources.UpdateTenantStatusBody{
		Status: input.NewStatus,
	}, map[int][]error{
		400: {errs.ErrValidateBadRequest},
		404: {errs.ErrTenantNotFound},
		409: {errs.ErrInvalidTenantStatusTransition},
	})
	if err != nil {
		return nil, err
	}

	return response, nil
}
