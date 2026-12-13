package services

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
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

// EST requests bypass Authz, so the audit principal is the identity the DMS
// authenticated: the validated bootstrap certificate, the external webhook that
// authorized the request, or anonymous when the DMS performs no authentication.
func TestAuthenticateESTRecordsTheAuthenticatedPrincipal(t *testing.T) {
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"authorized":true}`))
	}))
	defer webhook.Close()

	bootstrap := &x509.Certificate{Subject: pkix.Name{CommonName: "boot-01"}, SerialNumber: big.NewInt(0x1a2b)}
	x509Principal := "x509:boot-01/" + helpers.SerialNumberToHexString(bootstrap.SerialNumber)
	hook := models.WebhookCall{Name: "corp-auth", Url: webhook.URL, Method: http.MethodPost, Config: models.WebhookCallHttpClient{HTTPClient: config.HTTPClient{AuthMode: config.NoAuth}}}
	accept := func(_ context.Context, l *logrus.Entry, _ []*x509.Certificate) (*logrus.Entry, error) { return l, nil }
	reject := func(_ context.Context, l *logrus.Entry, _ []*x509.Certificate) (*logrus.Entry, error) {
		return l, errors.New("untrusted bootstrap certificate")
	}

	for _, test := range []struct {
		mode     models.ESTAuthMode
		validate clientCertValidator
		want     string
	}{
		{mode: models.ESTAuthModeClientCertificate, validate: accept, want: x509Principal},
		{mode: models.ESTAuthModeClientCertificateAndWebhook, validate: accept, want: x509Principal},
		{mode: models.ESTAuthModeExternalWebhook, validate: reject, want: "webhook:corp-auth"},
		{mode: models.ESTAuthModeNoAuth, validate: reject, want: "anonymous"},
		{mode: models.ESTAuthModeClientCertificate, validate: reject, want: ""},
	} {
		t.Run(string(test.mode)+"/"+test.want, func(t *testing.T) {
			ctx := context.WithValue(context.Background(), core.LamassuContextKeyAuthCredentialStruct, bootstrap)
			ctx, authenticated := chelpers.WithAuthenticatedPrincipalSlot(ctx)
			opts := models.EnrollmentOptionsESTRFC7030{AuthMode: test.mode, AuthOptionsExternalWebhook: hook}

			_, err := DMSManagerServiceBackend{}.authenticateEST(ctx, logrus.NewEntry(logrus.New()), opts, &x509.CertificateRequest{}, "dms1", "enrollment", test.validate)

			if test.want == "" {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, test.want, authenticated())
		})
	}
}
