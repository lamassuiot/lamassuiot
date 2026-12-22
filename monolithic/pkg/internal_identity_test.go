package pkg

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	authzmodels "github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/store"
	middleware "github.com/lamassuiot/lamassuiot/v4/connectors/authz/sdk/gin-middleware"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/http/identityextractors/clientcertificateextractor"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The bootstrap principal, stored as JSON like the authz service does, must be
// matched by the real X.509 matcher against the shared internal certificate.
func TestInternalIdentityBootstrapPrincipalMatchesCertificate(t *testing.T) {
	id, err := newInternalIdentity()
	require.NoError(t, err)

	entry := id.bootstrapEntry(true)
	raw, err := json.Marshal(entry.AuthConfig)
	require.NoError(t, err)
	var authConfig map[string]any
	require.NoError(t, json.Unmarshal(raw, &authConfig))
	principal := authzmodels.Principal{ID: entry.PrincipalID, Type: entry.PrincipalType, Active: true, AuthConfig: authConfig}

	matched, err := store.X509Matcher{}.Match([]authzmodels.Principal{principal}, id.cert)

	require.NoError(t, err)
	assert.Equal(t, []string{entry.PrincipalID}, matched)
	assert.Equal(t, "x509", entry.PrincipalType)
	assert.Equal(t, []string{superAdminPolicyID}, entry.PolicyIDs)
	assert.Empty(t, id.bootstrapEntry(false).PolicyIDs)
}

// Internal clients present the shared certificate the way Envoy forwards a client
// certificate, so the services' identity extractor picks it up.
func TestInternalIdentityWrapSendsCertificateAsForwardedClientCert(t *testing.T) {
	id, err := newInternalIdentity()
	require.NoError(t, err)
	var received http.Header
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = r.Header.Clone()
	}))
	t.Cleanup(server.Close)

	resp, err := id.wrap(&http.Client{}).Get(server.URL)
	require.NoError(t, err)
	resp.Body.Close()

	certs := clientcertificateextractor.NewEnvoyClientCertificateExtractor(logrus.NewEntry(logrus.New())).ExtractCertificate(received)
	require.Len(t, certs, 1)
	assert.True(t, certs[0].Equal(id.cert))
}

// The gateway strips the identity, routing and forwarded client-certificate headers
// that only it or internal services may set: otherwise an external client could
// choose the identity the services see. The list is literal on purpose, so dropping
// a header from gatewayStripHeaders fails this test.
func TestGatewayStripsReservedHeaders(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	var received http.Header
	router.Use(stripIncomingHeaders())
	router.GET("/", func(c *gin.Context) { received = c.Request.Header.Clone() })
	reserved := []string{"X-Principal-Id", "X-Lms-Source", "X-Request-Id", "X-Forwarded-Cert", "X-Forwarded-Client-Cert", "Ssl-Client-Cert", "X-Amzn-Mtls-Clientcert", "X-Forwarded-Tls-Client-Cert"}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, h := range reserved {
		req.Header.Set(h, "forged")
	}

	router.ServeHTTP(httptest.NewRecorder(), req)

	for _, h := range reserved {
		assert.Empty(t, received.Get(h), h)
	}
}

// The assembled gateway engine must strip forged identity headers before it adds
// the X-Forwarded-Client-Cert built from the TLS peer certificate: a forged header
// must not survive, and only the gateway's own value may reach the services.
func TestGatewayEngineReplacesForgedIdentityHeaders(t *testing.T) {
	gin.SetMode(gin.TestMode)
	id, err := newInternalIdentity()
	require.NoError(t, err)
	peer := []*x509.Certificate{id.cert}
	engine := newGatewayEngine()
	var received http.Header
	engine.GET("/", func(c *gin.Context) { received = c.Request.Header.Clone() })
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: peer}
	req.Header.Set("X-Principal-Id", "forged")
	req.Header.Set("X-Forwarded-Client-Cert", "forged")

	engine.ServeHTTP(httptest.NewRecorder(), req)

	assert.Empty(t, received.Get("X-Principal-Id"))
	assert.Equal(t, []string{envoyStyleClientCertHeader(peer)}, received.Values("X-Forwarded-Client-Cert"))
}

// Services run with authorization disabled only when no authz service runs; with one,
// they must use the remote engine.
func TestServicesAuthzClient(t *testing.T) {
	assert.Equal(t, middleware.NoAuthzEngine{}, servicesAuthzClient(0).Engine)

	withAuthz := servicesAuthzClient(4321)
	assert.Nil(t, withAuthz.Engine)
	assert.Equal(t, 4321, withAuthz.Port)
	assert.Equal(t, "127.0.0.1", withAuthz.Hostname)
}
