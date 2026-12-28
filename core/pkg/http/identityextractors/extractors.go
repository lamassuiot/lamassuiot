package identityextractors

import (
	"net/http"

	"github.com/gin-gonic/gin"
	core "github.com/lamassuiot/lamassuiot/v4/core"
	"github.com/sirupsen/logrus"
)

type IdentityExtractor string

const (
	IdentityExtractorNoAuth IdentityExtractor = "NO_AUTH"
)

type HttpAuthReqExtractor interface {
	ExtractAuthentication(ctx *gin.Context, req http.Request)
}

func RequestMetadataToContextMiddleware(logger *logrus.Entry) gin.HandlerFunc {
	// Precedence, first match wins:
	//  1. Client certificate forwarded by a TLS-terminating gateway (header):
	//     the end client's certificate, as the authz connector also prefers
	//     XFCC over a bearer token.
	//  2. Bearer JWT: a user request relayed by a gateway.
	//  3. Certificate of the TLS connection: behind a gateway this is the
	//     gateway's own mTLS certificate, so it must not shadow 1 or 2.
	authExtractors := []HttpAuthReqExtractor{
		ClientCertificateExtractor{
			logger: logger,
		},

		JWTExtractor{
			logger: logger,
		},

		PeerCertificateExtractor{
			logger: logger,
		},
	}

	return func(c *gin.Context) {
		for _, authExtractor := range authExtractors {
			authExtractor.ExtractAuthentication(c, *c.Request)
			if _, ok := c.Get(core.LamassuContextKeyAuthType); ok {
				break
			}
		}

		c.Next()
	}
}
