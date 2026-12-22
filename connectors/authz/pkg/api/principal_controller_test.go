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

type recordingPrincipalService struct {
	service.PrincipalService
	created  *models.Principal
	existing *models.Principal
	updated  *models.Principal
}

func (s *recordingPrincipalService) GetPrincipal(_ context.Context, _ string) (*models.Principal, error) {
	return s.existing, nil
}

func (s *recordingPrincipalService) UpdatePrincipal(_ context.Context, principal *models.Principal) error {
	s.updated = principal
	return nil
}

func (s *recordingPrincipalService) CreatePrincipal(_ context.Context, principal *models.Principal) error {
	s.created = principal
	return nil
}

func TestCreatePrincipalAuthConfig(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		name   string
		body   string
		want   models.AuthConfig
		status int
	}{
		{name: "oidc omitted", body: `{"name":"John Doe","type":"oidc"}`, status: http.StatusBadRequest},
		{name: "oidc null", body: `{"name":"John Doe","type":"oidc","auth_config":null}`, status: http.StatusBadRequest},
		{name: "oidc empty", body: `{"name":"John Doe","type":"oidc","auth_config":{}}`, status: http.StatusBadRequest},
		{name: "x509 omitted", body: `{"name":"John Doe","type":"x509"}`, status: http.StatusBadRequest},
		{name: "x509 null", body: `{"name":"John Doe","type":"x509","auth_config":null}`, status: http.StatusBadRequest},
		{name: "x509 empty", body: `{"name":"John Doe","type":"x509","auth_config":{}}`, status: http.StatusBadRequest},
		{name: "oidc provided", body: `{"name":"John Doe","type":"oidc","auth_config":{"claims":[]}}`, want: models.AuthConfig{"claims": []any{}}, status: http.StatusCreated},
		{name: "x509 provided", body: `{"name":"John Doe","type":"x509","auth_config":{"match_mode":"cn","subject_cn":"client"}}`, want: models.AuthConfig{"match_mode": "cn", "subject_cn": "client"}, status: http.StatusCreated},
		{name: "other type omitted", body: `{"name":"John Doe","type":"custom"}`, status: http.StatusCreated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := &recordingPrincipalService{}
			router := gin.New()
			router.POST("/principals", NewPrincipalController(svc).CreatePrincipal)
			req := httptest.NewRequest(http.MethodPost, "/principals", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()

			router.ServeHTTP(rec, req)

			require.Equal(t, tc.status, rec.Code)
			if tc.status == http.StatusBadRequest {
				require.Nil(t, svc.created)
				require.Contains(t, rec.Body.String(), "auth_config")
				return
			}
			require.NotNil(t, svc.created)
			require.Equal(t, tc.want, svc.created.AuthConfig)
		})
	}
}

func TestUpdatePrincipalAuthConfig(t *testing.T) {
	gin.SetMode(gin.TestMode)
	current := models.AuthConfig{"match_mode": "cn", "subject_cn": "client"}
	for _, tc := range []struct {
		name   string
		typ    string
		body   string
		want   models.AuthConfig
		status int
	}{
		{name: "oidc empty", typ: "oidc", body: `{"auth_config":{}}`, status: http.StatusBadRequest},
		{name: "x509 empty", typ: "x509", body: `{"auth_config":{}}`, status: http.StatusBadRequest},
		{name: "x509 omitted keeps config", typ: "x509", body: `{"name":"renamed"}`, want: current, status: http.StatusOK},
		{name: "x509 null keeps config", typ: "x509", body: `{"auth_config":null}`, want: current, status: http.StatusOK},
		{name: "x509 provided", typ: "x509", body: `{"auth_config":{"match_mode":"cn","subject_cn":"other"}}`, want: models.AuthConfig{"match_mode": "cn", "subject_cn": "other"}, status: http.StatusOK},
		{name: "other type empty", typ: "custom", body: `{"auth_config":{}}`, want: models.AuthConfig{}, status: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := &recordingPrincipalService{existing: &models.Principal{ID: "p1", Name: "John Doe", Type: tc.typ, AuthConfig: current}}
			router := gin.New()
			router.PUT("/principals/:id", NewPrincipalController(svc).UpdatePrincipal)
			req := httptest.NewRequest(http.MethodPut, "/principals/p1", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()

			router.ServeHTTP(rec, req)

			require.Equal(t, tc.status, rec.Code)
			if tc.status == http.StatusBadRequest {
				require.Nil(t, svc.updated)
				require.Contains(t, rec.Body.String(), "auth_config")
				return
			}
			require.NotNil(t, svc.updated)
			require.Equal(t, tc.want, svc.updated.AuthConfig)
		})
	}
}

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
