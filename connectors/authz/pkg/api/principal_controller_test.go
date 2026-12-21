package api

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
	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/api/dto"
	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/service"
	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/store"
	lamassu "github.com/lamassuiot/lamassuiot/v4/core"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type associationTestPrincipals struct {
	service.PrincipalService
	err          error
	associatedBy string
	associations []models.TenantPrincipal
}

func (p *associationTestPrincipals) AssociatePrincipal(_ context.Context, _, _, associatedBy string) error {
	p.associatedBy = associatedBy
	return p.err
}

func (p *associationTestPrincipals) DisassociatePrincipal(context.Context, string, string) error {
	return p.err
}

func (p *associationTestPrincipals) GetTenantPrincipals(context.Context, string, *resources.QueryParameters) ([]models.TenantPrincipal, string, error) {
	return p.associations, "", p.err
}

func TestAssociatePrincipal_StatusCodes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cases := map[string]struct {
		body string
		err  error
		want int
	}{
		"associated":          {`{"principal_id":"user-1"}`, nil, http.StatusOK},
		"missing principal":   {`{}`, nil, http.StatusBadRequest},
		"tenant not found":    {`{"principal_id":"user-1"}`, errs.ErrTenantNotFound, http.StatusNotFound},
		"principal not found": {`{"principal_id":"user-1"}`, fmt.Errorf("%w: user-1", store.ErrPrincipalNotFound), http.StatusNotFound},
		"tenant deleted":      {`{"principal_id":"user-1"}`, fmt.Errorf("%w: tenant-a", service.ErrTenantDeleted), http.StatusConflict},
		"already associated":  {`{"principal_id":"user-1"}`, fmt.Errorf("%w: tenant=tenant-a principal=user-1", store.ErrAssociationAlreadyExists), http.StatusConflict},
		"storage failure":     {`{"principal_id":"user-1"}`, errors.New("connection refused"), http.StatusInternalServerError},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			ctrl := NewPrincipalController(&associationTestPrincipals{err: tc.err})
			router := gin.New()
			router.POST("/tenants/:tenantId/principals", ctrl.AssociatePrincipal)

			req := httptest.NewRequest(http.MethodPost, "/tenants/tenant-a/principals", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			assert.Equal(t, tc.want, rec.Code)
		})
	}
}

func TestAssociatePrincipal_AssociatedByIsTheCaller(t *testing.T) {
	gin.SetMode(gin.TestMode)
	principals := &associationTestPrincipals{}
	ctrl := NewPrincipalController(principals)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		ctx := context.WithValue(c.Request.Context(), lamassu.LamassuContextKeyMatchedPrincipals, []string{"admin", "ops-team"})
		c.Request = c.Request.WithContext(ctx)
	})
	router.POST("/tenants/:tenantId/principals", ctrl.AssociatePrincipal)

	req := httptest.NewRequest(http.MethodPost, "/tenants/tenant-a/principals", strings.NewReader(`{"principal_id":"user-1","associated_by":"someone-else"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "admin,ops-team", principals.associatedBy)
}

func TestDisassociatePrincipal_StatusCodes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cases := map[string]struct {
		err  error
		want int
	}{
		"disassociated":   {nil, http.StatusNoContent},
		"not associated":  {fmt.Errorf("%w: tenant=tenant-a principal=user-1", store.ErrAssociationNotFound), http.StatusNotFound},
		"storage failure": {errors.New("connection refused"), http.StatusInternalServerError},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			ctrl := NewPrincipalController(&associationTestPrincipals{err: tc.err})
			router := gin.New()
			router.DELETE("/tenants/:tenantId/principals/:principalId", ctrl.DisassociatePrincipal)

			req := httptest.NewRequest(http.MethodDelete, "/tenants/tenant-a/principals/user-1", nil)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			assert.Equal(t, tc.want, rec.Code)
		})
	}
}

func TestGetTenantPrincipals_ReturnsAssociations(t *testing.T) {
	gin.SetMode(gin.TestMode)
	principals := &associationTestPrincipals{associations: []models.TenantPrincipal{
		{TenantID: "tenant-a", PrincipalID: "user-1", AssociatedBy: "admin"},
	}}
	ctrl := NewPrincipalController(principals)
	router := gin.New()
	router.GET("/tenants/:tenantId/principals", ctrl.GetTenantPrincipals)

	req := httptest.NewRequest(http.MethodGet, "/tenants/tenant-a/principals", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	var resp dto.ListTenantPrincipalsResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "tenant-a", resp.TenantID)
	require.Len(t, resp.List, 1)
	assert.Equal(t, "user-1", resp.List[0].PrincipalID)
	assert.Equal(t, "admin", resp.List[0].AssociatedBy)
}
