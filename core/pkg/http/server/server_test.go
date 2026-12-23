package server

import (
	"context"
	"crypto/elliptic"
	"crypto/tls"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

func TestRequestModeAcceptsClientCertificateFromAnotherIssuer(t *testing.T) {
	key, err := helpers.GenerateECDSAKey(elliptic.P256())
	require.NoError(t, err)
	ca, err := helpers.GenerateSelfSignedCertificate(key, "configured-ca")
	require.NoError(t, err)
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caPath, []byte(helpers.CertificateToPEM(ca)), 0600))
	auth := cconfig.HttpServerAuthentication{}
	auth.MutualTLS.Enabled = true
	auth.MutualTLS.ValidationMode = cconfig.Request
	auth.MutualTLS.CACertificateFile = caPath
	tlsConfig, err := ServerTLSConfig(logrus.NewEntry(logrus.New()), auth)
	require.NoError(t, err)

	clientCertServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(clientCertServer.Close)
	clientCert := clientCertServer.TLS.Certificates[0]
	received := make(chan bool, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received <- len(r.TLS.PeerCertificates) == 1
		w.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = tlsConfig
	server.StartTLS()
	t.Cleanup(server.Close)
	client := server.Client()
	client.Transport.(*http.Transport).TLSClientConfig.Certificates = []tls.Certificate{clientCert}
	resp, err := client.Get(server.URL)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	require.True(t, <-received, "request mode must allow the application to inspect a client certificate from another issuer")
}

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

// In request and any modes Go never verifies the client certificate against
// ClientCAs; the list would only stop clients from sending certificates of
// other issuers. These modes therefore neither need nor advertise a client CA.
func TestServerTLSConfigUnverifiedModesDoNotUseClientCA(t *testing.T) {
	for _, tc := range []struct {
		mode cconfig.MutualTLSMode
		auth tls.ClientAuthType
	}{
		{mode: cconfig.Request, auth: tls.RequestClientCert},
		{mode: cconfig.Any, auth: tls.RequireAnyClientCert},
	} {
		t.Run(string(tc.mode), func(t *testing.T) {
			auth := cconfig.HttpServerAuthentication{}
			auth.MutualTLS.Enabled = true
			auth.MutualTLS.ValidationMode = tc.mode
			auth.MutualTLS.CACertificateFile = filepath.Join(t.TempDir(), "missing-ca.pem")

			tlsConfig, err := ServerTLSConfig(logrus.NewEntry(logrus.New()), auth)

			require.NoError(t, err)
			require.Equal(t, tc.auth, tlsConfig.ClientAuth)
			require.Nil(t, tlsConfig.ClientCAs)
			require.Equal(t, uint16(tls.VersionTLS12), tlsConfig.MaxVersion)
		})
	}
}

// Recovery must also cover the built-in middlewares (extractors, logger), not
// only the route handlers. The panicking middleware is placed just before the
// last built-in middleware to stand in for a panic inside one of them.
func TestRecoveryCoversBuiltInMiddlewares(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := NewGinEngine(logrus.NewEntry(logrus.New()), Options{Recovery: true})
	last := len(router.Handlers) - 1
	panicking := func(*gin.Context) { panic("malformed client certificate header") }
	router.Handlers = append(router.Handlers[:last:last], panicking, router.Handlers[last])
	router.GET("/", func(c *gin.Context) { c.Status(http.StatusNoContent) })
	rec := httptest.NewRecorder()

	require.NotPanics(t, func() { router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil)) })
	require.Equal(t, http.StatusInternalServerError, rec.Code)
}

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

func TestServerTLSConfigPreservesMutualTLSModes(t *testing.T) {
	logger := logrus.NewEntry(logrus.New())
	testServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(testServer.Close)
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: testServer.Certificate().Raw}), 0600))

	tests := []struct {
		name string
		mode string
		auth tls.ClientAuthType
	}{
		{name: "strict", mode: "strict", auth: tls.RequireAndVerifyClientCert},
		{name: "any", mode: "any", auth: tls.RequireAnyClientCert},
		{name: "request", mode: "request", auth: tls.RequestClientCert},
		{name: "empty defaults to strict", mode: "", auth: tls.RequireAndVerifyClientCert},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := cconfig.HttpServerAuthentication{}
			cfg.MutualTLS.Enabled = true
			cfg.MutualTLS.ValidationMode = cconfig.MutualTLSMode(tt.mode)
			cfg.MutualTLS.CACertificateFile = caPath

			tlsConfig, err := ServerTLSConfig(logger, cfg)

			require.NoError(t, err)
			require.NotNil(t, tlsConfig)
			require.Equal(t, tt.auth, tlsConfig.ClientAuth)
			if tt.auth == tls.RequestClientCert || tt.auth == tls.RequireAnyClientCert {
				require.Nil(t, tlsConfig.ClientCAs)
			} else {
				require.NotNil(t, tlsConfig.ClientCAs)
				require.Len(t, tlsConfig.ClientCAs.Subjects(), 1)
			}
			require.Equal(t, uint16(tls.VersionTLS12), tlsConfig.MaxVersion)
		})
	}

	disabled, err := ServerTLSConfig(logger, cconfig.HttpServerAuthentication{})
	require.NoError(t, err)
	require.Nil(t, disabled)

	cfg := cconfig.HttpServerAuthentication{}
	cfg.MutualTLS.Enabled = true
	cfg.MutualTLS.ValidationMode = "unsupported"
	cfg.MutualTLS.CACertificateFile = caPath
	tlsConfig, err := ServerTLSConfig(logger, cfg)
	require.NoError(t, err)
	require.Equal(t, tls.RequireAndVerifyClientCert, tlsConfig.ClientAuth)
}

func TestInjectVersionIntoOpenAPI(t *testing.T) {
	openAPI := []byte("openapi: 3.0.0\ninfo:\n  title: Authz\n  version: template\n")

	require.Contains(t, string(InjectVersionIntoOpenAPI(openAPI, "v4.2.1")), "version: v4.2.1")
	require.Contains(t, string(InjectVersionIntoOpenAPI(openAPI, "")), "version: template")
	require.Equal(t, "not yaml: [", string(InjectVersionIntoOpenAPI([]byte("not yaml: ["), "v1")))
	require.Equal(t, "title: Authz\n", string(InjectVersionIntoOpenAPI([]byte("title: Authz\n"), "v1")))
}

func TestOpenAPIGinHandlerServesDocument(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.GET("/openapi", OpenAPIGinHandler([]byte("openapi: 3.0.0\n")))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/openapi", nil))
	require.Equal(t, http.StatusOK, response.Code)
	require.Equal(t, "application/yaml", response.Header().Get("Content-Type"))
	require.Contains(t, response.Body.String(), "openapi")
}

func TestRunHTTPRouterRejectsInvalidHTTPSCredentials(t *testing.T) {
	cfg := cconfig.HttpServer{
		ListenAddress: "127.0.0.1",
		Port:          0,
		Protocol:      cconfig.HTTPS,
		CertFile:      t.TempDir() + "/missing-cert.pem",
		KeyFile:       t.TempDir() + "/missing-key.pem",
	}

	port, err := RunHTTPRouter(logrus.NewEntry(logrus.New()), http.NewServeMux(), cfg, models.APIServiceInfo{}, nil, Options{})

	require.Error(t, err)
	require.Equal(t, -1, port)
	require.ErrorContains(t, err, "load HTTPS server certificate and key")
}

func TestRunHTTPRouterRejectsOccupiedAddress(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer occupied.Close()

	cfg := cconfig.HttpServer{
		ListenAddress: "127.0.0.1",
		Port:          occupied.Addr().(*net.TCPAddr).Port,
	}
	port, err := RunHTTPRouter(logrus.NewEntry(logrus.New()), http.NewServeMux(), cfg, models.APIServiceInfo{}, nil, Options{})
	require.Error(t, err)
	require.Equal(t, -1, port)
}

// A renewed certificate must be served on new connections without a restart.
func TestRunHTTPRouterServesRenewedCertificate(t *testing.T) {
	dir := t.TempDir()
	cfg := cconfig.HttpServer{
		ListenAddress: "127.0.0.1",
		Protocol:      cconfig.HTTPS,
		CertFile:      filepath.Join(dir, "tls.crt"),
		KeyFile:       filepath.Join(dir, "tls.key"),
	}
	writeKeyPair := func(cn string) {
		key, err := helpers.GenerateECDSAKey(elliptic.P256())
		require.NoError(t, err)
		cert, err := helpers.GenerateSelfSignedCertificate(key, cn)
		require.NoError(t, err)
		keyPEM, err := helpers.PrivateKeyToPEM(key)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(cfg.CertFile, []byte(helpers.CertificateToPEM(cert)), 0o600))
		require.NoError(t, os.WriteFile(cfg.KeyFile, []byte(keyPEM), 0o600))
	}
	writeKeyPair("initial")

	port, shutdown, err := RunHTTPRouterWithShutdown(logrus.NewEntry(logrus.New()), http.NewServeMux(), cfg, models.APIServiceInfo{}, nil, Options{})
	require.NoError(t, err)
	defer shutdown()

	servedCN := func() string {
		conn, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port), &tls.Config{InsecureSkipVerify: true})
		require.NoError(t, err)
		defer conn.Close()
		return conn.ConnectionState().PeerCertificates[0].Subject.CommonName
	}
	require.Equal(t, "initial", servedCN())

	writeKeyPair("renewed")
	require.Equal(t, "renewed", servedCN())
}
