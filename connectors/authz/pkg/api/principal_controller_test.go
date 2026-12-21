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
	created *models.Principal
}

func (s *recordingPrincipalService) CreatePrincipal(_ context.Context, principal *models.Principal) error {
	s.created = principal
	return nil
}

func TestCreatePrincipalAuthConfig(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		name string
		body string
		want models.AuthConfig
	}{
		{name: "omitted", body: `{"name":"John Doe","type":"oidc"}`},
		{name: "null", body: `{"name":"John Doe","type":"oidc","auth_config":null}`},
		{name: "provided", body: `{"name":"John Doe","type":"oidc","auth_config":{"issuer":"example"}}`, want: models.AuthConfig{"issuer": "example"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := &recordingPrincipalService{}
			router := gin.New()
			router.POST("/principals", NewPrincipalController(svc).CreatePrincipal)
			req := httptest.NewRequest(http.MethodPost, "/principals", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()

			router.ServeHTTP(rec, req)

			require.Equal(t, http.StatusCreated, rec.Code)
			require.NotNil(t, svc.created)
			require.Equal(t, tc.want, svc.created.AuthConfig)
		})
	}
}
