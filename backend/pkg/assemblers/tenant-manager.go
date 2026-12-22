package assemblers

import (
	"context"
	"fmt"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/routes"
	lservices "github.com/lamassuiot/lamassuiot/v4/backend/pkg/services"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/storage/builder"
	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	httpserver "github.com/lamassuiot/lamassuiot/v4/core/pkg/http/server"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/lamassuiot/lamassuiot/v4/docs/specs"
	sdk "github.com/lamassuiot/lamassuiot/v4/sdk"
	log "github.com/sirupsen/logrus"
)

func AssembleTenantManagerServiceWithHTTPServer(conf config.TenantManagerConfig, serviceInfo models.APIServiceInfo) (*services.TenantManagerService, int, error) {
	service, err := AssembleTenantManagerService(conf, serviceInfo)
	if err != nil {
		return nil, -1, fmt.Errorf("could not assemble Tenant Manager Service. Exiting: %s", err)
	}

	lHttp := helpers.SetupLogger(conf.Server.LogLevel, "Tenant Manager", "HTTP Server")

	httpEngine := httpserver.NewGinEngine(lHttp, httpserver.Options{})
	httpGrp := httpEngine.Group("/")
	routes.NewTenantManagerHTTPLayer(httpGrp, *service, conf.AuthzClient, lHttp)

	var openApiContent []byte
	if conf.OpenAPI.Enabled {
		openApiContent = specs.TenantManager
	}

	port, err := httpserver.RunHTTPRouter(lHttp, httpEngine, conf.Server, serviceInfo, openApiContent, httpserver.Options{})
	if err != nil {
		return nil, -1, fmt.Errorf("could not run Tenant Manager http server: %s", err)
	}

	return service, port, nil
}

func AssembleTenantManagerService(conf config.TenantManagerConfig, serviceInfo models.APIServiceInfo) (*services.TenantManagerService, error) {
	sdk.InitOtelSDK(context.Background(), "Tenant Manager Service", conf.OtelConfig, serviceInfo)

	lSvc := helpers.SetupLogger(conf.Logs.Level, "Tenant Manager", "Service")
	lStorage := helpers.SetupLogger(conf.Storage.LogLevel, "Tenant Manager", "Storage")

	tenantsStorage, err := createTenantManagerStorageInstance(lStorage, conf.Storage)
	if err != nil {
		return nil, fmt.Errorf("could not create Tenant Manager storage instance: %s", err)
	}

	svc := lservices.NewTenantManagerService(lservices.TenantManagerBuilder{
		Logger:         lSvc,
		TenantsStorage: tenantsStorage,
	})

	return &svc, nil
}

func createTenantManagerStorageInstance(logger *log.Entry, conf cconfig.PluggableStorageEngine) (storage.ControlPlaneTenantRepo, error) {
	engine, err := builder.BuildStorageEngine(logger, conf)
	if err != nil {
		return nil, fmt.Errorf("could not create storage engine: %s", err)
	}

	tenantsStorage, err := engine.GetControlPlaneTenantStorage()
	if err != nil {
		return nil, fmt.Errorf("could not get Tenant Manager storage: %s", err)
	}

	return tenantsStorage, nil
}
