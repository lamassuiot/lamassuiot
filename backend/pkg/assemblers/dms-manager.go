package assemblers

import (
	"context"
	"fmt"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/config"
	auditpub "github.com/lamassuiot/lamassuiot/v4/backend/pkg/middlewares/audit"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/middlewares/eventpub"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/routes"
	lservices "github.com/lamassuiot/lamassuiot/v4/backend/pkg/services"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/storage/builder"
	coreaudit "github.com/lamassuiot/lamassuiot/v4/core/pkg/audit"
	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	coreeventbus "github.com/lamassuiot/lamassuiot/v4/core/pkg/eventbus"
	coreeventpub "github.com/lamassuiot/lamassuiot/v4/core/pkg/eventpub"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	httpserver "github.com/lamassuiot/lamassuiot/v4/core/pkg/http/server"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/lamassuiot/lamassuiot/v4/docs/specs"
	sdk "github.com/lamassuiot/lamassuiot/v4/sdk"
	log "github.com/sirupsen/logrus"
)

func AssembleDMSManagerServiceWithHTTPServer(conf config.DMSconfig, caService services.CAService, deviceService services.DeviceManagerService, serviceInfo models.APIServiceInfo) (*services.DMSManagerService, int, error) {
	service, err := AssembleDMSManagerService(conf, caService, deviceService, serviceInfo)
	if err != nil {
		return nil, -1, fmt.Errorf("could not assemble DMS Manager Service. Exiting: %s", err)
	}

	lHttp := chelpers.SetupLogger(conf.Server.LogLevel, "DMS Manager", "HTTP Server")

	httpEngine := httpserver.NewGinEngine(lHttp, httpserver.Options{})
	httpGrp := httpEngine.Group("/")
	routes.NewDMSManagerHTTPLayer(lHttp, httpGrp, *service, conf.AuthzClient)

	var openApiContent []byte
	if conf.OpenAPI.Enabled {
		openApiContent = specs.DMSManager
	}

	port, err := httpserver.RunHTTPRouter(lHttp, httpEngine, conf.Server, serviceInfo, openApiContent, httpserver.Options{})
	if err != nil {
		return nil, -1, fmt.Errorf("could not run DMS Manager http server: %s", err)
	}

	return service, port, nil
}

func AssembleDMSManagerService(conf config.DMSconfig, caService services.CAService, deviceService services.DeviceManagerService, serviceInfo models.APIServiceInfo) (*services.DMSManagerService, error) {
	sdk.InitOtelSDK(context.Background(), "DMS Manager Service", conf.OtelConfig, serviceInfo)

	lSvc := chelpers.SetupLogger(conf.Logs.Level, "DMS Manager", "Service")
	lMessaging := chelpers.SetupLogger(conf.PublisherEventBus.LogLevel, "DMS Manager", "Event Bus")
	lStorage := chelpers.SetupLogger(conf.Storage.LogLevel, "DMS Manager", "Storage")

	downCert, err := chelpers.ReadCertificateFromFile(conf.DownstreamCertificateFile)
	if err != nil {
		return nil, fmt.Errorf("could not read downstream certificate: %s", err)
	}

	devStorage, err := createDMSStorageInstance(lStorage, conf.Storage)
	if err != nil {
		return nil, fmt.Errorf("could not create dms storage instance: %s", err)
	}

	crlCacheMaxBytes, err := conf.CRLCache.MaxBytes()
	if err != nil {
		return nil, fmt.Errorf("invalid DMS config: %w", err)
	}
	crlCacheMaxTTL, err := conf.CRLCache.ValidatedMaxTTL()
	if err != nil {
		return nil, fmt.Errorf("invalid DMS config: %w", err)
	}

	svc := lservices.NewDMSManagerService(lservices.DMSManagerBuilder{
		Logger:                lSvc,
		DMSStorage:            devStorage,
		CAClient:              caService,
		DevManagerCli:         deviceService,
		DownstreamCertificate: downCert,
		CRLCacheMaxBytes:      crlCacheMaxBytes,
		CRLCacheMaxTTL:        crlCacheMaxTTL,
	})

	dmsSvc := svc.(*lservices.DMSManagerServiceBackend)

	if conf.PublisherEventBus.Enabled {
		log.Infof("Event Bus is enabled")
		pub, err := coreeventbus.NewEventBusPublisher(conf.PublisherEventBus, "dms-manager", lMessaging)
		if err != nil {
			return nil, fmt.Errorf("could not create Event Bus publisher: %s", err)
		}

		svc = eventpub.NewDMSEventPublisher(&coreeventpub.CloudEventPublisher{
			Publisher: pub,
			ServiceID: "dms-manager",
			Logger:    lMessaging,
		})(svc)
		svc = auditpub.NewDmsAuditEventPublisher(*coreaudit.NewAuditPublisher(&coreeventpub.CloudEventPublisher{
			Publisher: pub,
			ServiceID: "dms-manager",
			Logger:    lMessaging,
		}))(svc)

		//this utilizes the middlewares from within the DMS service (if svc.service.func is used instead of regular svc.func)
		dmsSvc.SetService(svc)
	}

	return &svc, nil
}

func createDMSStorageInstance(logger *log.Entry, conf cconfig.PluggableStorageEngine) (storage.DMSRepo, error) {
	storage, err := builder.BuildStorageEngine(logger, conf)
	if err != nil {
		return nil, fmt.Errorf("could not create storage engine: %s", err)
	}
	dmsStorage, err := storage.GetDMSStorage()
	if err != nil {
		return nil, fmt.Errorf("could not get device storage: %s", err)
	}
	return dmsStorage, nil
}
