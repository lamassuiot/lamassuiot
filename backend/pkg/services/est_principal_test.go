package services

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// EST requests bypass Authz, so the audit principals are the identities the DMS
// authenticated: the validated bootstrap certificate, the external webhook that
// authorized the request, both when the DMS requires both, or anonymous when
// the DMS performs no authentication.
func TestAuthenticateESTRecordsTheAuthenticatedPrincipals(t *testing.T) {
	webhookAnswering := func(authorized bool) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if authorized {
				_, _ = w.Write([]byte(`{"authorized":true}`))
			} else {
				_, _ = w.Write([]byte(`{"authorized":false}`))
			}
		}))
	}
	allow := webhookAnswering(true)
	defer allow.Close()
	deny := webhookAnswering(false)
	defer deny.Close()

	bootstrap := &x509.Certificate{Subject: pkix.Name{CommonName: "boot-01"}, SerialNumber: big.NewInt(0x1a2b)}
	x509Principal := "x509:boot-01/" + helpers.SerialNumberToHexString(bootstrap.SerialNumber)
	hook := func(name, url string) models.WebhookCall {
		return models.WebhookCall{Name: name, Url: url, Method: http.MethodPost, Config: models.WebhookCallHttpClient{HTTPClient: config.HTTPClient{AuthMode: config.NoAuth}}}
	}
	accept := func(_ context.Context, l *logrus.Entry, _ []*x509.Certificate) (*logrus.Entry, error) { return l, nil }
	reject := func(_ context.Context, l *logrus.Entry, _ []*x509.Certificate) (*logrus.Entry, error) {
		return l, errors.New("untrusted bootstrap certificate")
	}
	allowHost := strings.TrimPrefix(allow.URL, "http://")

	for _, test := range []struct {
		name     string
		mode     models.ESTAuthMode
		validate clientCertValidator
		webhook  models.WebhookCall
		wantErr  bool
		want     []string
	}{
		{name: "certificate", mode: models.ESTAuthModeClientCertificate, validate: accept, want: []string{x509Principal}},
		{name: "certificate and webhook", mode: models.ESTAuthModeClientCertificateAndWebhook, validate: accept, webhook: hook("corp-auth", allow.URL), want: []string{x509Principal, "webhook:corp-auth"}},
		// The certificate authenticated the device although the webhook did
		// not authorize the request: the device is not recorded as unverified.
		{name: "certificate and denying webhook", mode: models.ESTAuthModeClientCertificateAndWebhook, validate: accept, webhook: hook("corp-auth", deny.URL), wantErr: true, want: []string{x509Principal}},
		{name: "rejected certificate and webhook", mode: models.ESTAuthModeClientCertificateAndWebhook, validate: reject, webhook: hook("corp-auth", allow.URL), wantErr: true},
		{name: "webhook", mode: models.ESTAuthModeExternalWebhook, validate: reject, webhook: hook("corp-auth", allow.URL), want: []string{"webhook:corp-auth"}},
		// An unnamed webhook is identified by its host, never by an empty name.
		{name: "unnamed webhook", mode: models.ESTAuthModeExternalWebhook, validate: reject, webhook: hook("", allow.URL), want: []string{"webhook:" + allowHost}},
		{name: "no authentication", mode: models.ESTAuthModeNoAuth, validate: reject, want: []string{"anonymous"}},
		{name: "rejected certificate", mode: models.ESTAuthModeClientCertificate, validate: reject, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.WithValue(context.Background(), core.LamassuContextKeyAuthCredentialStruct, bootstrap)
			ctx, authenticated := chelpers.WithAuthenticatedPrincipalSlot(ctx)
			opts := models.EnrollmentOptionsESTRFC7030{AuthMode: test.mode, AuthOptionsExternalWebhook: test.webhook}

			_, err := DMSManagerServiceBackend{}.authenticateEST(ctx, logrus.NewEntry(logrus.New()), opts, &x509.CertificateRequest{}, "dms1", "enrollment", test.validate)

			if test.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, test.want, authenticated())
		})
	}
}
