package pkg

import (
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

// Every forwarded client-certificate header the services' identity extractors accept
// must be stripped at the gateway: otherwise an external client could replay any
// public certificate, such as the internal identity's, as its own.
func TestGatewayStripsEveryForwardedClientCertificateHeader(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	var received http.Header
	router.Use(stripIncomingHeaders())
	router.GET("/", func(c *gin.Context) { received = c.Request.Header.Clone() })
	forwarded := []string{"X-Forwarded-Client-Cert", "Ssl-Client-Cert", "X-Amzn-Mtls-Clientcert", "X-Forwarded-Tls-Client-Cert"}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, h := range forwarded {
		req.Header.Set(h, "forged")
	}

	router.ServeHTTP(httptest.NewRecorder(), req)

	for _, h := range forwarded {
		assert.Empty(t, received.Get(h), h)
	}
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
