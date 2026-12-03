package routes

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/config"
	middleware "github.com/lamassuiot/lamassuiot/v4/connectors/authz/sdk/gin-middleware"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTenantManagerOpenAPIContractCoversEveryEndpoint(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	logger := logrus.NewEntry(logrus.New())
	client := config.AuthzClient{Protocol: "http", BasePath: "/api/authz", Hostname: "localhost", Port: 8080}
	contract := registerTenantManagerRoutes(router.Group("/api/tenantmanager"), nil, newRemoteAuthzEngine(client, models.TenantManagerSource, logger), logger)
	require.Len(t, contract.Declarations(), 5)
	require.NoError(t, contract.ValidateRoutes(router.Routes()))
	assert.Equal(t, len(router.Routes()), len(contract.Declarations()))
	file, err := os.Open("../../../docs/specs/tenant-manager-openapi.yaml")
	require.NoError(t, err)
	defer file.Close()
	require.NoError(t, contract.ValidateOpenAPI(file))
}

func TestTenantManagerEveryEndpointRunsItsDeclaredGuard(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, authenticated := range []bool{true, false} {
		t.Run(fmt.Sprintf("authenticated=%v", authenticated), func(t *testing.T) {
			router := gin.New()
			if authenticated {
				router.Use(func(c *gin.Context) {
					c.Set("lamassu.io/ctx/auth-type", "jwt")
					c.Set("lamassu.io/ctx/auth-credential-string", "test-credential")
					c.Next()
				})
			}
			engine := &contractTestEngine{}
			contract := registerTenantManagerRoutes(router.Group("/api/tenantmanager"), nil, engine, logrus.NewEntry(logrus.New()))
			require.NoError(t, contract.ValidateRoutes(router.Routes()))
			for _, route := range contract.Declarations() {
				t.Run(route.Method+" "+route.Path, func(t *testing.T) {
					engine.calls = 0
					engine.key = nil
					engine.declaration = middleware.Declaration{}
					requestPath := strings.ReplaceAll(route.Path, ":id", "tenant-123")
					response := httptest.NewRecorder()
					router.ServeHTTP(response, httptest.NewRequest(route.Method, requestPath, nil))
					if !authenticated {
						assert.Equal(t, http.StatusUnauthorized, response.Code)
						assert.Zero(t, engine.calls)
						return
					}
					expectedStatus := http.StatusForbidden
					if route.Authz.Check == "filter" {
						expectedStatus = http.StatusInternalServerError
					}
					assert.Equal(t, expectedStatus, response.Code)
					assert.Equal(t, 1, engine.calls)
					assert.Equal(t, route.Authz, engine.declaration)
					var expectedKey map[string]string
					if route.Authz.Action != "create" && route.Authz.Check != "filter" {
						expectedKey = map[string]string{"id": "tenant-123"}
					}
					assert.Equal(t, expectedKey, engine.key)
				})
			}
		})
	}
}
