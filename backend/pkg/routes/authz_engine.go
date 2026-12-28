package routes

import (
	"fmt"
	"sync"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/config"
	authzschemas "github.com/lamassuiot/lamassuiot/v4/connectors/authz"
	authzcore "github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/core"
	authzSdk "github.com/lamassuiot/lamassuiot/v4/connectors/authz/sdk"
	middleware "github.com/lamassuiot/lamassuiot/v4/connectors/authz/sdk/gin-middleware"
	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/sdk"
	"github.com/sirupsen/logrus"
)

// newRemoteAuthzEngine constructs an authz RemoteEngine from the given client config,
// unless the config carries an engine injected in code. Fatals on startup if the SDK
// client cannot be created.
func newRemoteAuthzEngine(authzConf config.AuthzClient, source string, logger *logrus.Entry) authzcore.AuthzEngine {
	if authzConf.Engine != nil {
		return authzConf.Engine
	}
	sdkCfg := authzSdk.DefaultConfig(
		fmt.Sprintf("%s://%s:%d%s", authzConf.Protocol, authzConf.Hostname, authzConf.Port, authzConf.BasePath),
		source,
	)
	// The CA and client certificate only apply to HTTPS, so do not require
	// them to be readable for an HTTP client.
	if authzConf.Protocol == cconfig.HTTPS {
		tlsConfig, err := sdk.BuildClientTLSConfig(authzConf.HTTPClient)
		if err != nil {
			logger.Fatalf("Failed to load authz client TLS settings: %v", err)
			return nil // unreachable; Fatalf exits
		}
		sdkCfg.TLSConfig = tlsConfig
	}
	switch {
	case authzConf.AuthMode == cconfig.JWT || authzConf.AuthMode == cconfig.ApiKey:
		logger.Warnf("authz client auth_mode %q is not supported; requests to authz are sent without client credentials", authzConf.AuthMode)
	case authzConf.AuthMode == cconfig.MTLS && authzConf.Protocol != cconfig.HTTPS:
		logger.Warnf("authz client auth_mode mtls has no effect over protocol %q; requests to authz are sent without client credentials", authzConf.Protocol)
	}
	client, err := authzSdk.NewClient(sdkCfg)
	if err != nil {
		logger.Fatalf("Failed to create authz SDK client: %v", err)
		return nil // unreachable; Fatalf exits
	}
	return authzSdk.NewRemoteEngine(client)
}

// The embedded PKI schemas are parsed once and shared by every service layer.
var pkiSchemas = sync.OnceValues(authzschemas.PKISchemas)

// pkiAuthz builds a middleware for a "pki" entity, rejecting unknown entities at startup.
func pkiAuthz(engine authzcore.AuthzEngine, schemaName, entityType string, logger *logrus.Entry) *middleware.AuthzMiddleware {
	schemas, err := pkiSchemas()
	if err != nil {
		panic(err)
	}
	return middleware.MustNewAuthzMiddleware(engine, schemas, "pki", schemaName, entityType, logger)
}
