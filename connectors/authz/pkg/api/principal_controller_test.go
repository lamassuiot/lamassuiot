package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/service"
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
