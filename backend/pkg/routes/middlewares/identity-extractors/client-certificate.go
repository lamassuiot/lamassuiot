package identityextractors

import (
	"context"
	"crypto/x509"
	"net/http"

	"github.com/gin-gonic/gin"
	clientcertificateextractor "github.com/lamassuiot/lamassuiot/v4/backend/pkg/routes/middlewares/identity-extractors/client-certificate-extractor"
	"github.com/lamassuiot/lamassuiot/v4/core"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/sirupsen/logrus"
)

const (
	IdentityExtractorClientCertificate IdentityExtractor = "CLIENT_CERTIFICATE"
)

// ClientCertificateExtractor identifies the caller by the client certificate a
// TLS-terminating proxy forwards in a request header (Envoy, Nginx, AWS ALB,
// Traefik).
type ClientCertificateExtractor struct {
	logger *logrus.Entry
}

func (extractor ClientCertificateExtractor) ExtractAuthentication(ctx *gin.Context, req http.Request) {
	crts, err := extractor.getCertificateFromHeader(req.Header)
	if err != nil {
		extractor.logger.Tracef("something went wrong while processing headers: %s", err)
		return
	}

	if len(crts) > 0 {
		setClientCertificateIdentity(ctx, req, crts[0])
	}
}

// PeerCertificateExtractor identifies the caller by the certificate presented
// on the TLS connection. Behind a gateway this is the gateway's own
// certificate, so it must run after the extractors for forwarded identities.
type PeerCertificateExtractor struct {
	logger *logrus.Entry
}

func (extractor PeerCertificateExtractor) ExtractAuthentication(ctx *gin.Context, req http.Request) {
	if req.TLS == nil || len(req.TLS.PeerCertificates) == 0 {
		extractor.logger.Trace("No certificate presented in peer connection")
		return
	}

	extractor.logger.Trace("Using certificate presented in peer connection")
	setClientCertificateIdentity(ctx, req, req.TLS.PeerCertificates[0])
}

func setClientCertificateIdentity(ctx *gin.Context, req http.Request, crt *x509.Certificate) {
	crtS := models.X509Certificate(*crt)

	ctx.Set(core.LamassuContextKeyAuthType, string(IdentityExtractorClientCertificate))
	ctx.Set(core.LamassuContextKeyAuthCredentialString, crtS.String())
	ctx.Set(core.LamassuContextKeyAuthCredentialStruct, crt)
	ctx.Set(core.LamassuContextKeyAuthID, crt.Subject.CommonName)
	ctx.Set(core.LamassuContextKeyAuthContext, map[string]any{
		"crt": crtS.String(),
	})

	reqCtx := req.Context()
	reqCtx = context.WithValue(reqCtx, core.LamassuContextKeyAuthCredentialStruct, crt)
	reqCtx = context.WithValue(reqCtx, core.LamassuContextKeyAuthCredentialString, crtS.String())
	reqCtx = context.WithValue(reqCtx, core.LamassuContextKeyAuthType, string(IdentityExtractorClientCertificate))
	reqCtx = context.WithValue(reqCtx, core.LamassuContextKeyAuthID, crt.Subject.CommonName)
	reqCtx = context.WithValue(reqCtx, core.LamassuContextKeyAuthContext, map[string]any{
		"crt": crtS.String(),
	})
	if ctx.Request != nil {
		ctx.Request = ctx.Request.WithContext(reqCtx)
	}
}

type ClientCertificateReqExtractor interface {
	ExtractCertificate(http.Header) []*x509.Certificate
}

func (extractor ClientCertificateExtractor) getCertificateFromHeader(h http.Header) ([]*x509.Certificate, error) {
	headerExtractors := []ClientCertificateReqExtractor{
		clientcertificateextractor.NewEnvoyClientCertificateExtractor(extractor.logger),
		clientcertificateextractor.NewNginxClientCertificateExtractor(extractor.logger),
		clientcertificateextractor.NewAwsALBClientCertificateExtractor(extractor.logger),
		clientcertificateextractor.NewTraefikClientCertificateExtractor(extractor.logger),
	}

	for _, headerExtractor := range headerExtractors {
		certs := headerExtractor.ExtractCertificate(h)

		if len(certs) > 0 {
			return certs, nil
		}
	}

	return nil, nil
}
