package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/service"
	coremodels "github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
)

type capStubMatcher struct {
	principals []string
}

func (m *capStubMatcher) MatchPrincipals(_ context.Context, _ any, _ string) ([]string, error) {
	return m.principals, nil
}

type capStubTenantChecker struct {
	allowed map[string]map[string]bool
}

func (c *capStubTenantChecker) IsPrincipalInTenant(_ context.Context, tenantID, principalID string) (bool, error) {
	return c.allowed[tenantID][principalID], nil
}

func TestCapabilitiesControllerEnforcesTenantID(t *testing.T) {
	gin.SetMode(gin.TestMode)

	resolver := service.NewIdentityResolver(&capStubMatcher{principals: []string{"p-tenant-a"}}, nil, nil)
	resolver.SetTenantPrincipalChecker(&capStubTenantChecker{
		allowed: map[string]map[string]bool{
			"tenant-a": {"p-tenant-a": true},
		},
	})

	ctrl := NewCapabilitiesController(nil, nil, nil, resolver, logrus.NewEntry(logrus.New()))
	router := gin.New()
	router.POST("/capabilities/global", ctrl.GetGlobalCapabilities)
	router.POST("/match/capabilities/global", ctrl.MatchAndGetGlobalCapabilities)

	t.Run("GetGlobalCapabilities rejects principal outside requested tenant with 403", func(t *testing.T) {
		body := bytes.NewBufferString(`{"principal_id":"p-tenant-a","tenant_id":"tenant-b"}`)
		req := httptest.NewRequest(http.MethodPost, "/capabilities/global", body)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusForbidden, w.Code)
	})

	t.Run("MatchAndGetGlobalCapabilities rejects matched principal outside requested tenant with 403", func(t *testing.T) {
		body := bytes.NewBufferString(`{"auth_type":"oidc","auth_material":"jwt-token","tenant_id":"tenant-b"}`)
		req := httptest.NewRequest(http.MethodPost, "/match/capabilities/global", body)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusForbidden, w.Code)
	})
}

type capFailingTenantChecker struct{}

func (capFailingTenantChecker) IsPrincipalInTenant(context.Context, string, string) (bool, error) {
	return false, fmt.Errorf("%w: %w", service.ErrTenantCheckUnavailable, errors.New("connection refused"))
}

func TestCapabilitiesControllerReturns503WhenTenantCheckFails(t *testing.T) {
	gin.SetMode(gin.TestMode)

	resolver := service.NewIdentityResolver(&capStubMatcher{principals: []string{"p-tenant-a"}}, nil, nil)
	resolver.SetTenantPrincipalChecker(capFailingTenantChecker{})

	ctrl := NewCapabilitiesController(nil, nil, nil, resolver, logrus.NewEntry(logrus.New()))
	router := gin.New()
	router.POST("/capabilities/global", ctrl.GetGlobalCapabilities)
	router.POST("/match/capabilities/global", ctrl.MatchAndGetGlobalCapabilities)

	cases := map[string]struct {
		path string
		body string
	}{
		"by principal_id":  {"/capabilities/global", `{"principal_id":"p-tenant-a","tenant_id":"tenant-a"}`},
		"by auth material": {"/match/capabilities/global", `{"auth_type":"oidc","auth_material":"jwt-token","tenant_id":"tenant-a"}`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.path, bytes.NewBufferString(tc.body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)

			assert.Equal(t, http.StatusServiceUnavailable, w.Code)
		})
	}
}

type capTenantsPrincipals struct {
	service.PrincipalService
	tenants []coremodels.Tenant
	err     error
}

func (p *capTenantsPrincipals) GetAccessibleTenants(context.Context, []string) ([]coremodels.Tenant, error) {
	return p.tenants, p.err
}

func TestMatchAndGetTenants(t *testing.T) {
	gin.SetMode(gin.TestMode)

	validBody := `{"auth_type":"oidc","auth_material":"jwt-token"}`
	tenants := []coremodels.Tenant{{ID: "tenant-a", Name: "North Plant"}}
	cases := map[string]struct {
		body     string
		matched  []string
		tenants  []coremodels.Tenant
		err      error
		want     int
		wantBody string
	}{
		"accessible tenants":    {validBody, []string{"user-1"}, tenants, nil, http.StatusOK, `{"tenants":[{"id":"tenant-a","name":"North Plant"}],"matched_principals":["user-1"]}`},
		"no accessible tenants": {validBody, []string{"user-1"}, nil, nil, http.StatusOK, `{"tenants":[],"matched_principals":["user-1"]}`},
		"missing credential":    {`{"auth_type":"oidc"}`, []string{"user-1"}, tenants, nil, http.StatusBadRequest, ""},
		"no matching principal": {validBody, nil, tenants, nil, http.StatusUnauthorized, ""},
		"catalog unavailable":   {validBody, []string{"user-1"}, nil, fmt.Errorf("%w: %w", service.ErrTenantCheckUnavailable, errors.New("connection refused")), http.StatusServiceUnavailable, ""},
		"unexpected error":      {validBody, []string{"user-1"}, nil, errors.New("unexpected"), http.StatusInternalServerError, ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			resolver := service.NewIdentityResolver(&capStubMatcher{principals: tc.matched}, nil, nil)
			ctrl := NewCapabilitiesController(nil, &capTenantsPrincipals{tenants: tc.tenants, err: tc.err}, nil, resolver, logrus.NewEntry(logrus.New()))
			router := gin.New()
			router.POST("/match/tenants", ctrl.MatchAndGetTenants)

			req := httptest.NewRequest(http.MethodPost, "/match/tenants", bytes.NewBufferString(tc.body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)

			assert.Equal(t, tc.want, w.Code)
			if tc.wantBody != "" {
				assert.JSONEq(t, tc.wantBody, w.Body.String())
			}
		})
	}
}
