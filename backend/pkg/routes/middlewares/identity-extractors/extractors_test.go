package identityextractors

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	core "github.com/lamassuiot/lamassuiot/v4/core"
	"github.com/sirupsen/logrus"
)

func fakeJWT(payload string) string {
	enc := base64.RawURLEncoding
	return enc.EncodeToString([]byte(`{"alg":"none"}`)) + "." + enc.EncodeToString([]byte(payload)) + ".sig"
}

// A user request relayed by a gateway that connects with its own mTLS
// certificate must be identified by the user's JWT, not by the gateway's
// connection certificate.
func TestRequestMetadataMiddlewarePrefersJWTOverTLSPeerCertificate(t *testing.T) {
	gin.SetMode(gin.TestMode)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+fakeJWT(`{"sub":"alice"}`))
	req.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{{Subject: pkix.Name{CommonName: "gateway"}}},
	}

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = req

	RequestMetadataToContextMiddleware(logrus.New().WithField("test", "test"))(c)

	if got, _ := c.Get(core.LamassuContextKeyAuthType); got != string(IdentityExtractorJWT) {
		t.Errorf("expected auth type %s, got %v", IdentityExtractorJWT, got)
	}
	if got, _ := c.Get(core.LamassuContextKeyAuthID); got != "alice" {
		t.Errorf("expected auth id alice, got %v", got)
	}
}

func TestRequestMetadataMiddlewareFallsBackToClientCertificateWithoutJWT(t *testing.T) {
	gin.SetMode(gin.TestMode)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{{Subject: pkix.Name{CommonName: "device-1"}}},
	}

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = req

	RequestMetadataToContextMiddleware(logrus.New().WithField("test", "test"))(c)

	if got, _ := c.Get(core.LamassuContextKeyAuthType); got != string(IdentityExtractorClientCertificate) {
		t.Errorf("expected auth type %s, got %v", IdentityExtractorClientCertificate, got)
	}
	if got, _ := c.Get(core.LamassuContextKeyAuthID); got != "device-1" {
		t.Errorf("expected auth id device-1, got %v", got)
	}
}
