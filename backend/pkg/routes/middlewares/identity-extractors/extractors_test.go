package identityextractors

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	core "github.com/lamassuiot/lamassuiot/v4/core"
	"github.com/sirupsen/logrus"
)

func fakeJWT(payload string) string {
	enc := base64.RawURLEncoding
	return enc.EncodeToString([]byte(`{"alg":"none"}`)) + "." + enc.EncodeToString([]byte(payload)) + ".sig"
}

// envoyXFCC returns an x-forwarded-client-cert value carrying a self-signed
// certificate with the given common name.
func envoyXFCC(t *testing.T, cn string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pemCrt := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return `Cert="` + url.QueryEscape(string(pemCrt)) + `"`
}

// A device whose certificate the gateway forwards keeps its certificate
// identity even if it also sends a bearer token: EST client-certificate auth
// and the authz connector (XFCC over Bearer) both rely on it.
func TestRequestMetadataMiddlewarePrefersForwardedCertificateOverJWT(t *testing.T) {
	gin.SetMode(gin.TestMode)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+fakeJWT(`{"sub":"alice"}`))
	req.Header.Set("x-forwarded-client-cert", envoyXFCC(t, "device-1"))
	req.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{{Subject: pkix.Name{CommonName: "gateway"}}},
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
	if _, ok := c.Request.Context().Value(core.LamassuContextKeyAuthCredentialStruct).(*x509.Certificate); !ok {
		t.Errorf("expected the forwarded certificate in the request context")
	}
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
