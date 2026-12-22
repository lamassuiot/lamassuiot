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
	authExtractors := []HttpAuthReqExtractor{
		// JWT goes first: a gateway relaying user traffic connects with its own
		// mTLS certificate, which must not shadow the user's token.
		JWTExtractor{
			logger: logger,
		},

		ClientCertificateExtractor{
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
