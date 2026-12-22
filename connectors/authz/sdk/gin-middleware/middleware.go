package middleware

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/core"
	authzengine "github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/engine"
	authzsdk "github.com/lamassuiot/lamassuiot/v4/connectors/authz/sdk"
	lamassucore "github.com/lamassuiot/lamassuiot/v4/core"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/sirupsen/logrus"
)

// AuthzMiddleware provides authorization checking for HTTP requests
type AuthzMiddleware struct {
	engine            core.AuthzEngine
	entityType        string
	entityPrimaryKeys []string
	schemaName        string
	namespace         string
	logger            *logrus.Entry
	definition        *authzengine.SchemaDefinition
}

// NewSimpleAuthzMiddleware creates middleware for entities whose primary key column is "id".
// AuthzCheck reads the entity key from the URL path parameter :id, e.g.:
//
//	router.GET("/organizations/:id", mw.AuthzCheck("read"), handler)
//
// For entities whose PK column is not "id" (e.g. device_id), use NewCompositeAuthzMiddleware.
func NewSimpleAuthzMiddleware(engine core.AuthzEngine, namespace, schemaName, entityType string, logger *logrus.Entry) *AuthzMiddleware {
	return &AuthzMiddleware{engine: engine, namespace: namespace, schemaName: schemaName, entityType: entityType, entityPrimaryKeys: []string{"id"}, logger: logger}
}

// NewCompositeAuthzMiddleware creates middleware for entities with a composite primary key.
// Each element of pkColumns must match a URL path parameter name used in the route, e.g.:
//
//	router.GET("/tenants/:tenant_id/devices/:device_id", mw.AuthzCheck("read"), handler)
//	→ NewCompositeAuthzMiddleware(engine, "iot_schema", "public", "device", []string{"tenant_id", "device_id"}, logger)
func NewCompositeAuthzMiddleware(engine core.AuthzEngine, namespace, schemaName, entityType string, pkColumns []string, logger *logrus.Entry) *AuthzMiddleware {
	return &AuthzMiddleware{engine: engine, namespace: namespace, schemaName: schemaName, entityType: entityType, entityPrimaryKeys: pkColumns, logger: logger}
}

// AuthzCheckCustom is the core check handler. entityKeyFunc is called on each request
// to build the entity key map, giving callers full control over how the key is extracted
// (URL path params, query params, headers, decoded body, etc.).
func (m *AuthzMiddleware) AuthzCheckCustom(action string, entityKeyFunc func(*gin.Context) map[string]string) gin.HandlerFunc {
	if m.definition != nil && !m.definition.HasAction(action) {
		panic(fmt.Sprintf("invalid authz declaration: %s.%s.%s action %q; atomic actions: %v; global actions: %v", m.namespace, m.schemaName, m.entityType, action, m.definition.AtomicActions, m.definition.GlobalActions))
	}
	return func(c *gin.Context) {
		if m.admitAuthzDisabled(c) {
			c.Next()
			return
		}

		authType, authMaterial, err := extractAuthInputs(c)
		if err != nil {
			c.AbortWithStatusJSON(401, gin.H{"error": err.Error()})
			return
		}

		entityKey := entityKeyFunc(c)
		// An extractor that cannot resolve the entity key aborts the request itself:
		// authorizing on a partial key would check a different entity than the caller asked for.
		if c.IsAborted() {
			return
		}

		authorized, matchedPrincipals, err := m.engine.MatchAndAuthorize(c.Request.Context(), authType, authMaterial, m.namespace, m.schemaName, action, m.entityType, entityKey)
		if err != nil {
			helpers.ConfigureLogger(c.Request.Context(), m.logger).Errorf("error in MatchAndAuthorize: %v", err)
			abortWithAuthzServiceError(c, err)
			return
		}

		if !authorized {
			c.AbortWithStatusJSON(403, gin.H{"error": "Access denied"})
			return
		}

		c.Set("matched_principals", matchedPrincipals)
		reqCtx := context.WithValue(c.Request.Context(), lamassucore.LamassuContextKeyMatchedPrincipals, matchedPrincipals)
		c.Request = c.Request.WithContext(reqCtx)
		c.Next()
	}
}

// reauthorizer returns the decision of AuthzCheckCustom as a function that reports it instead of aborting the
// request. entityKeyFunc must not abort the request either.
func (m *AuthzMiddleware) reauthorizer(action string, entityKeyFunc func(*gin.Context) map[string]string) func(context.Context, *gin.Context) (bool, error) {
	return func(ctx context.Context, c *gin.Context) (bool, error) {
		if m.authzDisabled() {
			return true, nil
		}
		authType, authMaterial, err := extractAuthInputs(c)
		if err != nil {
			return false, err
		}
		allowed, _, err := m.engine.MatchAndAuthorize(ctx, authType, authMaterial, m.namespace, m.schemaName, action, m.entityType, entityKeyFunc(c))
		if err != nil {
			return false, err
		}
		return allowed, nil
	}
}

// AuthzCheckCustomField extracts the entity key from the named URL path params.
func (m *AuthzMiddleware) AuthzCheckCustomField(action string, paramFields []string) gin.HandlerFunc {
	return m.AuthzCheckCustom(action, func(c *gin.Context) map[string]string {
		pk := make(map[string]string, len(paramFields))
		for _, field := range paramFields {
			pk[field] = c.Param(field)
		}
		return pk
	})
}

// AuthzCheck extracts the entity key from URL path params using the primary key columns
// configured on the middleware.
func (m *AuthzMiddleware) AuthzCheck(action string) gin.HandlerFunc {
	return m.AuthzCheckCustomField(action, m.entityPrimaryKeys)
}

func (s *AuthzMiddleware) AuthListCheck() gin.HandlerFunc {
	return func(c *gin.Context) {
		if s.admitAuthzDisabled(c) {
			c.Next()
			return
		}

		authType, authMaterial, err := extractAuthInputs(c)
		if err != nil {
			c.AbortWithStatusJSON(401, gin.H{"error": err.Error()})
			return
		}

		authorizedList, matchedPrincipals, err := s.engine.MatchAndGetFilter(c.Request.Context(), authType, authMaterial, s.namespace, s.schemaName, s.entityType)
		if err != nil {
			helpers.ConfigureLogger(c.Request.Context(), s.logger).Errorf("error in MatchAndGetFilter: %v", err)
			abortWithAuthzServiceError(c, err)
			return
		}

		if len(authorizedList) != 0 {
			c.Set("authz_query", authorizedList)

			reqCtx := context.WithValue(c.Request.Context(), authzsdk.AuthzQueryKey, authorizedList)
			c.Request = c.Request.WithContext(reqCtx)
		}

		c.Set("matched_principals", matchedPrincipals)
		reqCtx := context.WithValue(c.Request.Context(), lamassucore.LamassuContextKeyMatchedPrincipals, matchedPrincipals)
		c.Request = c.Request.WithContext(reqCtx)
		c.Next()
	}
}

func (m *AuthzMiddleware) authzDisabled() bool {
	_, disabled := m.engine.(NoAuthzEngine)
	return disabled
}

// admitAuthzDisabled reports whether the middleware was built with NoAuthzEngine.
// It then admits the request without credentials and records NoAuthzPrincipal,
// suffixed with the claimed x-lms-source service if any, as the caller for audit
// attribution.
func (m *AuthzMiddleware) admitAuthzDisabled(c *gin.Context) bool {
	if !m.authzDisabled() {
		return false
	}
	principal := NoAuthzPrincipal
	if source := c.GetHeader(models.HttpSourceHeader); source != "" {
		principal += ":" + source
	}
	matchedPrincipals := []string{principal}
	c.Set("matched_principals", matchedPrincipals)
	c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), lamassucore.LamassuContextKeyMatchedPrincipals, matchedPrincipals))
	return true
}

type httpStatusCoder interface {
	HTTPStatusCode() int
}

func abortWithAuthzServiceError(c *gin.Context, err error) {
	if status, ok := authzServiceStatus(err); ok && status == http.StatusUnauthorized {
		c.AbortWithStatusJSON(status, gin.H{"error": "Authorization service error", "details": err.Error()})
		return
	}

	c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": "Authorization service error", "details": err.Error()})
}

func authzServiceStatus(err error) (int, bool) {
	var statusErr httpStatusCoder
	if errors.As(err, &statusErr) {
		status := statusErr.HTTPStatusCode()
		if status != 0 {
			return status, true
		}
	}

	return 0, false
}

func extractAuthInputs(c *gin.Context) (string, string, error) {
	authType, authTypeExists := c.Get("lamassu.io/ctx/auth-type")
	authCred, authCredExists := c.Get("lamassu.io/ctx/auth-credential-string")

	if !authCredExists || !authTypeExists {
		return "", "", fmt.Errorf("missing either auth-type or auth-credential-string")
	}

	authTypeString, ok := authType.(string)
	if !ok {
		return "", "", fmt.Errorf("auth-type is not actually a string")
	}

	authCredString, ok := authCred.(string)
	if !ok {
		return "", "", fmt.Errorf("auth-credential-string is not actually a string")
	}

	switch strings.ToLower(authTypeString) {
	case "client_certificate":
		return "x509", authCredString, nil
	case "jwt":
		return "oidc", authCredString, nil
	default:
		return "", "", fmt.Errorf("auth-type not supported")
	}
}
