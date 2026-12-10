package routes

import (
	"strings"

	"github.com/gin-gonic/gin"
	authzcore "github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/core"
	middleware "github.com/lamassuiot/lamassuiot/v4/connectors/authz/sdk/gin-middleware"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/controllers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/sirupsen/logrus"
)

func NewKMSHTTPLayer(parentRouterGroup *gin.RouterGroup, svc services.KMSService, authzConf config.AuthzClient, logger *logrus.Entry) {
	registerKMSRoutes(parentRouterGroup, svc, newRemoteAuthzEngine(authzConf, models.KMSSource, logger), logger)
}

// Production and tests share the URI/alias resolver and route declarations.
func registerKMSRoutes(parentRouterGroup *gin.RouterGroup, svc services.KMSService, engine authzcore.AuthzEngine, logger *logrus.Entry) *middleware.ContractRouter {
	routes := controllers.NewKMSHttpRoutes(svc)

	// The authz entity key of a KMS key is its id (C2). An id is used as is. Any other identifier (a PKCS#11 URI,
	// whose id= may be the engine name of a key stored before C2, a digest or an alias) is resolved with svc.GetKey, so
	// the key authorized is the key the handler acts on. Same rule as svc.GetKey; it lives in both places because the
	// authz middleware is bypassed in admin mode.
	keyIDExtractor := func(c *gin.Context) map[string]string {
		identifier := c.Param("id")

		if chelpers.IsKeyUUID(identifier) {
			return map[string]string{"id": strings.ToLower(identifier)}
		}

		if strings.HasPrefix(identifier, "pkcs11:") {
			keyUriParts, err := models.ParsePKCS11URI(identifier)
			if err != nil || keyUriParts["id"] == "" || keyUriParts["token-id"] == "" {
				c.AbortWithStatusJSON(400, gin.H{"err": errs.ErrValidateBadRequest.Error()})
				return nil
			}
		}

		// Resolving reads storage before the caller is known to be authorized, so every failure denies with the same
		// status: distinguishing "no such key" from "alias on several keys" here would tell an unauthorized caller
		// which identifiers exist.
		key, err := svc.GetKey(c.Request.Context(), services.GetKeyInput{Identifier: identifier})
		if err != nil {
			c.AbortWithStatusJSON(403, gin.H{"err": "Access denied"})
			return nil
		}

		return map[string]string{"id": key.ID}
	}

	kmsAuthzMw := pkiAuthz(engine, "kms", "kms_key", logger)

	rv1 := middleware.NewContractRouter(parentRouterGroup.Group("/v1"))

	rv1.GET("/stats", kmsAuthzMw.List(), routes.GetStats)
	rv1.GET("/engines", kmsAuthzMw.List(), routes.GetCryptoEngineProvider)
	rv1.GET("/crypto-policy", kmsAuthzMw.List(), routes.GetCryptoPolicy)

	profileAuthzMw := pkiAuthz(engine, "kms", "crypto_profile", logger)
	profileIDKey := map[string]string{"id": "id"}
	rv1.GET("/crypto-profiles", profileAuthzMw.List(), routes.GetCryptoProfiles)
	rv1.POST("/crypto-profiles", profileAuthzMw.Global("create"), routes.CreateCryptoProfile)
	rv1.GET("/crypto-profiles/:id", profileAuthzMw.Resource("read", profileIDKey), routes.GetCryptoProfile)
	rv1.PUT("/crypto-profiles/:id", profileAuthzMw.Resource("update", profileIDKey), routes.UpdateCryptoProfile)
	rv1.DELETE("/crypto-profiles/:id", profileAuthzMw.Resource("delete", profileIDKey), routes.DeleteCryptoProfile)

	rv1.GET("/keys", kmsAuthzMw.List(), routes.GetKeys)
	rv1.GET("/keys/:id", kmsAuthzMw.ResourceCustom("read", "id", keyIDExtractor), routes.GetKeyByID)
	rv1.POST("/keys", kmsAuthzMw.Global("create"), routes.CreateKey)
	rv1.POST("/keys/import", kmsAuthzMw.Global("create"), routes.ImportKey)
	// The authz list filter also scopes this lookup, so it only finds keys the caller can list.
	rv1.POST("/keys/lookup", kmsAuthzMw.List(), routes.GetKeysByPublicKey)
	rv1.PUT("/keys/:id/alias", kmsAuthzMw.ResourceCustom("update", "id", keyIDExtractor), routes.UpdateKeyAliases)
	rv1.PUT("/keys/:id/name", kmsAuthzMw.ResourceCustom("update", "id", keyIDExtractor), routes.UpdateKeyName)
	rv1.PUT("/keys/:id/tags", kmsAuthzMw.ResourceCustom("update", "id", keyIDExtractor), routes.UpdateKeyTags)
	rv1.PUT("/keys/:id/metadata", kmsAuthzMw.ResourceCustom("update", "id", keyIDExtractor), routes.UpdateKeyMetadata)
	// Lifecycle (C3, D4): removing a key is deactivate, then destroy; the metadata stays.
	rv1.POST("/keys/:id/activate", kmsAuthzMw.ResourceCustom("update", "id", keyIDExtractor), routes.ActivateKey)
	rv1.POST("/keys/:id/deactivate", kmsAuthzMw.ResourceCustom("delete", "id", keyIDExtractor), routes.DeactivateKey)
	rv1.POST("/keys/:id/revoke", kmsAuthzMw.ResourceCustom("delete", "id", keyIDExtractor), routes.RevokeKey)
	rv1.POST("/keys/:id/destroy", kmsAuthzMw.ResourceCustom("delete", "id", keyIDExtractor), routes.DestroyKey)
	rv1.GET("/keys/:id/attributes", kmsAuthzMw.ResourceCustom("read", "id", keyIDExtractor), routes.GetKeyAttributes)
	rv1.POST("/keys/:id/sign", kmsAuthzMw.ResourceCustom("sign", "id", keyIDExtractor), routes.SignMessage)
	// AES (C4): encrypting and decrypting are separate actions, so a client may encrypt without being able to decrypt.
	rv1.POST("/keys/:id/encrypt", kmsAuthzMw.ResourceCustom("encrypt", "id", keyIDExtractor), routes.EncryptMessage)
	rv1.POST("/keys/:id/decrypt", kmsAuthzMw.ResourceCustom("decrypt", "id", keyIDExtractor), routes.DecryptMessage)
	rv1.POST("/keys/:id/verify", kmsAuthzMw.ResourceCustom("read", "id", keyIDExtractor), routes.VerifySignature)
	return rv1
}
