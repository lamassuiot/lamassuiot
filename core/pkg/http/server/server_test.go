package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

func TestRunHTTPRouterRejectsInvalidClientCA(t *testing.T) {
	for _, tc := range []struct {
		name     string
		contents *string
	}{
		{name: "missing"},
		{name: "malformed", contents: ptrString("not a certificate")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "client-ca.pem")
			if tc.contents != nil {
				require.NoError(t, os.WriteFile(path, []byte(*tc.contents), 0600))
			}
			cfg := cconfig.HttpServer{Protocol: cconfig.HTTPS}
			cfg.Authentication.MutualTLS.Enabled = true
			cfg.Authentication.MutualTLS.CACertificateFile = path
			port, shutdown, err := RunHTTPRouterWithShutdown(logrus.NewEntry(logrus.New()), http.NewServeMux(), cfg, models.APIServiceInfo{}, nil, Options{})
			if shutdown != nil {
				t.Cleanup(shutdown)
			}
			require.ErrorContains(t, err, "load mTLS client CA certificate")
			require.Equal(t, -1, port)
			require.Nil(t, shutdown)
		})
	}
}

func ptrString(s string) *string { return &s }

func TestGinContextFallsBackToRequestContext(t *testing.T) {
	gin.SetMode(gin.TestMode)
	type contextKey struct{}
	router := NewGinEngine(logrus.NewEntry(logrus.New()), Options{})
	router.GET("/", func(c *gin.Context) {
		require.Equal(t, "value", c.Value(contextKey{}))
	})
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req = req.WithContext(context.WithValue(req.Context(), contextKey{}, "value"))
	router.ServeHTTP(httptest.NewRecorder(), req)
}

func TestRunHTTPRouterRejectsInvalidTimeout(t *testing.T) {
	cfg := cconfig.HttpServer{ReadTimeout: time.Nanosecond}
	_, _, err := RunHTTPRouterWithShutdown(logrus.NewEntry(logrus.New()), http.NewServeMux(), cfg, models.APIServiceInfo{}, nil, Options{})
	require.ErrorContains(t, err, "server.read_timeout")
}

func TestMTLSStartupLog(t *testing.T) {
	tests := []struct {
		name string
		mode cconfig.MutualTLSMode
		want string
	}{
		{name: "strict", mode: cconfig.Strict, want: "with mTLS enabled using 'strict' validation mode"},
		{name: "any", mode: cconfig.Any, want: "with mTLS enabled using 'any' validation mode (at least one client certificate MUST be sent but wont be validated)"},
		{name: "request", mode: cconfig.Request, want: "with mTLS enabled using 'request' validation mode (client certificate will be request although not mandatory to be sent. Behaves like optional mTLS)"},
		{name: "empty defaults to strict", want: "with mTLS enabled using 'strict' validation mode"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			authentication := cconfig.HttpServerAuthentication{}
			authentication.MutualTLS.Enabled = true
			authentication.MutualTLS.ValidationMode = tt.mode
			require.Equal(t, tt.want, mtlsStartupLog(authentication))
		})
	}

	require.Empty(t, mtlsStartupLog(cconfig.HttpServerAuthentication{}))
}

func TestNewHTTPServerDoesNotBuildTLSForHTTP(t *testing.T) {
	authentication := cconfig.HttpServerAuthentication{}
	authentication.MutualTLS.Enabled = true
	authentication.MutualTLS.CACertificateFile = t.TempDir() + "/missing-ca.pem"

	server, err := NewHTTPServer(
		logrus.NewEntry(logrus.New()),
		":0",
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
		cconfig.HTTP,
		authentication,
		Options{},
	)

	require.NoError(t, err)
	require.Nil(t, server.TLSConfig)
}
