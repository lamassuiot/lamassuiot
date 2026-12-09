package controllers

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// keyStateCAService fails every signing operation as the KMS does when the CA's key is deactivated, destroyed or not
// allowed to sign.
type keyStateCAService struct {
	services.CAService
	err error
}

func (s keyStateCAService) CreateCertificate(context.Context, services.CreateCertificateInput) (*models.Certificate, error) {
	return nil, s.err
}

func (s keyStateCAService) SignCertificate(context.Context, services.SignCertificateInput) (*models.Certificate, error) {
	return nil, s.err
}

func (s keyStateCAService) CreateCA(context.Context, services.CreateCAInput) (*models.CACertificate, error) {
	return nil, s.err
}

// The key lifecycle errors are the client's to solve: CA endpoints answer 409, as the KMS does (PR review F5).
func TestCAEndpointsAnswer409ForKeyLifecycleErrors(t *testing.T) {
	gin.SetMode(gin.TestMode)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	require.NoError(t, err)
	csr, err := x509.ParseCertificateRequest(der)
	require.NoError(t, err)
	signBody, err := json.Marshal(resources.SignCertificateBody{CertRequest: (*models.X509CertificateRequest)(csr), ProfileID: "p"})
	require.NoError(t, err)
	for _, sentinel := range []error{errs.ErrKeyWrongState, errs.ErrKeyDestroyed, errs.ErrKeyUsageNotAllowed, errs.ErrKeyUsageLimitExceeded} {
		h := &caHttpRoutes{svc: keyStateCAService{err: fmt.Errorf("KMS sign operation failed: %w", sentinel)}}
		r := gin.New()
		r.POST("/v1/certificates", h.CreateCertificate)
		r.POST("/v1/cas/:id/certificates/sign", h.SignCertificate)
		r.POST("/v1/cas", h.CreateCA)
		for path, body := range map[string]string{
			"/v1/certificates":            `{"ca_id":"c","key_spec":{"type":"ECDSA","bits":256},"subject":{"common_name":"x"}}`,
			"/v1/cas/c/certificates/sign": string(signBody),
			"/v1/cas":                     `{"key_metadata":{"type":"ECDSA","bits":256},"subject":{"common_name":"x"},"ca_expiration":{"type":"Duration","duration":"1h"}}`,
		} {
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
			assert.Equal(t, http.StatusConflict, rec.Code, "%s with %s: %s", path, sentinel, rec.Body.String())
		}
	}
}
