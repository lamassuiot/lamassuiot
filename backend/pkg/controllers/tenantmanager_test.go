package controllers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/require"
)

type tenantManagerTestService struct {
	services.TenantManagerService
	err         error
	getInput    services.GetTenantByIDInput
	createInput services.CreateTenantInput
	updateInput services.UpdateTenantInput
	statusInput services.UpdateTenantStatusInput
}

func (svc *tenantManagerTestService) GetTenants(_ context.Context, input services.GetTenantsInput) (string, error) {
	if svc.err != nil {
		return "", svc.err
	}
	input.ApplyFunc(models.Tenant{ID: "tenant-1", Name: "North Plant"})
	return "next-page", nil
}

func (svc *tenantManagerTestService) GetTenantByID(_ context.Context, input services.GetTenantByIDInput) (*models.Tenant, error) {
	svc.getInput = input
	if svc.err != nil {
		return nil, svc.err
	}
	return &models.Tenant{ID: input.ID}, nil
}

func (svc *tenantManagerTestService) CreateTenant(_ context.Context, input services.CreateTenantInput) (*models.Tenant, error) {
	svc.createInput = input
	if svc.err != nil {
		return nil, svc.err
	}
	return &models.Tenant{ID: "tenant-new", Name: input.Name, Description: input.Description}, nil
}

func (svc *tenantManagerTestService) UpdateTenant(_ context.Context, input services.UpdateTenantInput) (*models.Tenant, error) {
	svc.updateInput = input
	if svc.err != nil {
		return nil, svc.err
	}
	return &models.Tenant{ID: input.ID, Name: input.Name, Description: input.Description}, nil
}

func (svc *tenantManagerTestService) UpdateTenantStatus(_ context.Context, input services.UpdateTenantStatusInput) (*models.Tenant, error) {
	svc.statusInput = input
	if svc.err != nil {
		return nil, svc.err
	}
	return &models.Tenant{ID: input.ID, Status: input.NewStatus}, nil
}

func serveTenantManager(svc services.TenantManagerService, method, path, body string) *httptest.ResponseRecorder {
	gin.SetMode(gin.TestMode)
	routes := NewTenantManagerHttpRoutes(svc)
	router := gin.New()
	router.GET("/tenants", routes.GetTenants)
	router.POST("/tenants", routes.CreateTenant)
	router.GET("/tenants/:id", routes.GetTenantByID)
	router.PUT("/tenants/:id", routes.UpdateTenant)
	router.PUT("/tenants/:id/status", routes.UpdateTenantStatus)
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

func TestTenantManagerGetTenantsReturnsThePage(t *testing.T) {
	svc := &tenantManagerTestService{}

	response := serveTenantManager(svc, http.MethodGet, "/tenants", "")

	require.Equal(t, http.StatusOK, response.Code)
	var page resources.GetTenantsResponse
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &page))
	require.Equal(t, "next-page", page.NextBookmark)
	require.Len(t, page.List, 1)
	require.Equal(t, "tenant-1", page.List[0].ID)
}

func TestTenantManagerGetTenantByIDReadsTheIDFromThePath(t *testing.T) {
	svc := &tenantManagerTestService{}

	response := serveTenantManager(svc, http.MethodGet, "/tenants/0193abc", "")

	require.Equal(t, http.StatusOK, response.Code)
	require.Equal(t, "0193abc", svc.getInput.ID)
	var tenant models.Tenant
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &tenant))
	require.Equal(t, "0193abc", tenant.ID)
}

func TestTenantManagerCreateTenantReturnsCreated(t *testing.T) {
	svc := &tenantManagerTestService{}

	response := serveTenantManager(svc, http.MethodPost, "/tenants", `{"name":"North Plant","description":"Main factory"}`)

	require.Equal(t, http.StatusCreated, response.Code)
	require.Equal(t, "North Plant", svc.createInput.Name)
	require.Equal(t, "Main factory", svc.createInput.Description)
	var tenant models.Tenant
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &tenant))
	require.Equal(t, "tenant-new", tenant.ID)
}

func TestTenantManagerUpdateTenantCombinesPathAndBody(t *testing.T) {
	svc := &tenantManagerTestService{}

	response := serveTenantManager(svc, http.MethodPut, "/tenants/0193abc", `{"name":"Bilbao","description":"Bilbao plant"}`)

	require.Equal(t, http.StatusOK, response.Code)
	require.Equal(t, "0193abc", svc.updateInput.ID)
	require.Equal(t, "Bilbao", svc.updateInput.Name)
	require.Equal(t, "Bilbao plant", svc.updateInput.Description)
}

func TestTenantManagerUpdateTenantStatusCombinesPathAndBody(t *testing.T) {
	svc := &tenantManagerTestService{}

	response := serveTenantManager(svc, http.MethodPut, "/tenants/0193abc/status", `{"status":"SUSPENDED"}`)

	require.Equal(t, http.StatusOK, response.Code)
	require.Equal(t, "0193abc", svc.statusInput.ID)
	require.Equal(t, models.TenantSuspended, svc.statusInput.NewStatus)
}

func TestTenantManagerErrorResponses(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		method string
		path   string
		body   string
		status int
	}{
		{name: "invalid request", err: errs.ErrValidateBadRequest, method: http.MethodPost, path: "/tenants", body: `{"name":"North Plant"}`, status: http.StatusBadRequest},
		{name: "missing tenant", err: errs.ErrTenantNotFound, method: http.MethodGet, path: "/tenants/0193abc", status: http.StatusNotFound},
		{name: "wrapped missing tenant", err: fmt.Errorf("tenant lookup: %w", errs.ErrTenantNotFound), method: http.MethodGet, path: "/tenants/0193abc", status: http.StatusNotFound},
		{name: "duplicate name", err: errs.ErrTenantAlreadyExists, method: http.MethodPost, path: "/tenants", body: `{"name":"North Plant"}`, status: http.StatusConflict},
		{name: "forbidden status change", err: errs.ErrInvalidTenantStatusTransition, method: http.MethodPut, path: "/tenants/0193abc/status", body: `{"status":"ACTIVE"}`, status: http.StatusConflict},
		{name: "storage failure", err: errors.New("tenant storage unavailable"), method: http.MethodGet, path: "/tenants", status: http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := &tenantManagerTestService{err: tc.err}

			response := serveTenantManager(svc, tc.method, tc.path, tc.body)

			require.Equal(t, tc.status, response.Code)
		})
	}
}
