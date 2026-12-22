package api

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/lamassuiot/lamassuiot/v4/core"
	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	httpserver "github.com/lamassuiot/lamassuiot/v4/core/pkg/http/server"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

func TestNewGinEngineExtractsBearerCredentials(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := httpserver.NewGinEngine(logrus.NewEntry(logrus.New()), authzHTTPOptions)
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"dashboard-user"}`))
	token := strings.Join([]string{"header", payload, "signature"}, ".")

	router.GET("/protected", func(c *gin.Context) {
		authType, authTypeOK := c.Get(core.LamassuContextKeyAuthType)
		credential, credentialOK := c.Get(core.LamassuContextKeyAuthCredentialString)
		require.True(t, authTypeOK)
		require.True(t, credentialOK)
		require.Equal(t, "JWT", authType)
		require.Equal(t, token, credential)
		c.Status(http.StatusNoContent)
	})

	request := httptest.NewRequest(http.MethodGet, "/protected", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()

	router.ServeHTTP(response, request)

	require.Equal(t, http.StatusNoContent, response.Code)
}

func TestNewGinEnginePropagatesSourceHeader(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := httpserver.NewGinEngine(logrus.NewEntry(logrus.New()), authzHTTPOptions)
	router.GET("/source", func(c *gin.Context) {
		require.Equal(t, "service/ca", c.Request.Context().Value(core.LamassuContextKeySource))
		c.Status(http.StatusNoContent)
	})

	request := httptest.NewRequest(http.MethodGet, "/source", nil)
	request.Header.Set("x-lms-source", "service/ca")
	response := httptest.NewRecorder()

	router.ServeHTTP(response, request)

	require.Equal(t, http.StatusNoContent, response.Code)
}

func TestNewHTTPServerUsesDefaultTimeoutsAndAuthzHeaderTimeout(t *testing.T) {
	server, err := httpserver.NewHTTPServer(logrus.NewEntry(logrus.New()), ":0", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), cconfig.HTTP, cconfig.HttpServerAuthentication{}, authzHTTPOptions)

	require.NoError(t, err)
	require.Equal(t, 10*time.Second, server.ReadTimeout)
	require.Equal(t, 10*time.Second, server.ReadHeaderTimeout)
	require.Equal(t, 10*time.Second, server.WriteTimeout)
}

func TestHealthGinHandlerUsesAuthzHTTPMiddleware(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := httpserver.NewGinEngine(logrus.NewEntry(logrus.New()), authzHTTPOptions)
	router.GET("/health", httpserver.HealthGinHandler(models.APIServiceInfo{Version: "v4.2.1"}))

	request := httptest.NewRequest(http.MethodGet, "/health", nil)
	request.Header.Set("Origin", "https://dashboard.example")
	response := httptest.NewRecorder()

	router.ServeHTTP(response, request)

	require.Equal(t, http.StatusOK, response.Code)
	require.Equal(t, "*", response.Header().Get("Access-Control-Allow-Origin"))
	require.Contains(t, response.Body.String(), `"health":true`)
}

func TestRunHTTPRouterServesHealthAndOpenAPI(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cfg := cconfig.HttpServer{ListenAddress: "127.0.0.1", Port: 0, HealthCheckLogging: false}
	info := models.APIServiceInfo{Version: "v4.2.1"}
	port, shutdown, err := httpserver.RunHTTPRouterWithShutdown(logrus.NewEntry(logrus.New()), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), cfg, info, []byte("openapi: 3.0.0\ninfo:\n  version: template\n"), authzHTTPOptions)
	require.NoError(t, err)
	require.Positive(t, port)
	t.Cleanup(shutdown)

	client := &http.Client{Timeout: time.Second}
	health, err := client.Get("http://127.0.0.1:" + strconv.Itoa(port) + "/health")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, health.StatusCode)
	require.NoError(t, health.Body.Close())
	openAPI, err := client.Get("http://127.0.0.1:" + strconv.Itoa(port) + "/openapi")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, openAPI.StatusCode)
	require.Contains(t, openAPI.Header.Get("Content-Type"), "application/yaml")
	require.NoError(t, openAPI.Body.Close())
}
