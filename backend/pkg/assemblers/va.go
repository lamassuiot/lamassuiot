package assemblers

import (
	"context"
	"fmt"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/config"
	fssBuilder "github.com/lamassuiot/lamassuiot/v4/backend/pkg/fs-storage/builder"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/jobs"
	auditpub "github.com/lamassuiot/lamassuiot/v4/backend/pkg/middlewares/audit"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/middlewares/eventpub"
	otel "github.com/lamassuiot/lamassuiot/v4/backend/pkg/middlewares/otel"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/routes"
	beService "github.com/lamassuiot/lamassuiot/v4/backend/pkg/services"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/services/handlers"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/storage/builder"
	coreaudit "github.com/lamassuiot/lamassuiot/v4/core/pkg/audit"
	ceventbus "github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/eventbus"
	coreeventbus "github.com/lamassuiot/lamassuiot/v4/core/pkg/eventbus"
	coreeventpub "github.com/lamassuiot/lamassuiot/v4/core/pkg/eventpub"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	httpserver "github.com/lamassuiot/lamassuiot/v4/core/pkg/http/server"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/lamassuiot/lamassuiot/v4/docs/specs"
	sdk "github.com/lamassuiot/lamassuiot/v4/sdk"
	log "github.com/sirupsen/logrus"
	"gocloud.dev/blob"
)

var serviceID = "va"

func AssembleVAServiceWithHTTPServer(conf config.VAconfig, caService services.CAService, kmsService services.KMSService, serviceInfo models.APIServiceInfo) (*services.CRLService, *services.OCSPService, int, error) {
	crl, ocsp, err := AssembleVAService(conf, caService, kmsService, serviceInfo)
	if err != nil {
		return nil, nil, -1, fmt.Errorf("could not assemble VA Service. Exiting: %s", err)
	}

	lHttp := helpers.SetupLogger(conf.Server.LogLevel, "VA", "HTTP Server")

	httpEngine := httpserver.NewGinEngine(lHttp, httpserver.Options{})
	httpGrp := httpEngine.Group("/")
	routes.NewValidationRoutes(lHttp, httpGrp, *ocsp, *crl, conf.AuthzClient)

	var openApiContent []byte
	if conf.OpenAPI.Enabled {
		openApiContent = specs.VA
	}

	port, err := httpserver.RunHTTPRouter(lHttp, httpEngine, conf.Server, serviceInfo, openApiContent, httpserver.Options{})
	if err != nil {
		return nil, nil, -1, fmt.Errorf("could not run VA http server: %s", err)
	}

	return crl, ocsp, port, nil
}

func AssembleVAService(conf config.VAconfig, caService services.CAService, kmsService services.KMSService, serviceInfo models.APIServiceInfo) (*services.CRLService, *services.OCSPService, error) {
	sdk.InitOtelSDK(context.Background(), "VA Service", conf.OtelConfig, serviceInfo)

	lSvc := helpers.SetupLogger(conf.Logs.Level, "VA", "Service")
	lStorage := helpers.SetupLogger(conf.Storage.LogLevel, "VA", "Storage")

	storage, err := builder.BuildStorageEngine(lStorage, conf.Storage)
	if err != nil {
		return nil, nil, fmt.Errorf("could not create storage engine: %s", err)
	}

	crlSettingsRepo, err := storage.GetCRLSettingsStorage()
	if err != nil {
		return nil, nil, fmt.Errorf("could not get device storage: %s", err)
	}

	bucket, err := fssBuilder.BuildFSStorageEngine(lStorage, conf.FilesystemStorage)
	if err != nil {
		return nil, nil, fmt.Errorf("could not create filesystem storage engine: %s", err)
	}

	crl, err := beService.NewCRLService(beService.CRLServiceBuilder{
		Logger:    lSvc,
		CAClient:  caService,
		KMSClient: kmsService,
		VARepo:    crlSettingsRepo,
		VADomains: conf.VADomains,
		Bucket:    (*blob.Bucket)(bucket),
	})
	if err != nil {
		return nil, nil, fmt.Errorf("could not create CRL service: %s", err)
	}

	ocsp := beService.NewOCSPService(beService.OCSPServiceBuilder{
		Logger:    lSvc,
		CAClient:  caService,
		KMSClient: kmsService,
	})

	crlSvc := crl.(*beService.CRLServiceBackend)

	if conf.PublisherEventBus.Enabled {
		crl, err = createPublisherEventBus(conf, crl)
		if err != nil {
			return nil, nil, err
		}
	}

	// The tracer goes outermost, so its span encloses the audit middleware too:
	// jobs call the service with no span of their own.
	crl = otel.NewCRLOTelTracer()(crl)
	//this utilizes the middlewares from within the CRL service (if svc.service.func is used instead of regular svc.func)
	crlSvc.SetService(crl)

	if conf.SubscriberEventBus.Enabled {
		err := createSubscriberEventBus(conf, crl)
		if err != nil {
			return nil, nil, err
		}
	}

	if conf.CRLMonitoringJob.Enabled {
		err := createCRLMonitoringJob(conf, crl)
		if err != nil {
			return nil, nil, err
		}
	}

	return &crl, &ocsp, nil
}

func createPublisherEventBus(conf config.VAconfig, crl services.CRLService) (services.CRLService, error) {

	lMessaging := helpers.SetupLogger(conf.PublisherEventBus.LogLevel, "VA", "Event Bus")
	lMessaging.Infof("Publisher Event Bus is enabled")
	pub, err := coreeventbus.NewEventBusPublisher(conf.PublisherEventBus, serviceID, lMessaging)
	if err != nil {
		return nil, fmt.Errorf("could not create Event Bus publisher: %s", err)
	}

	crl = eventpub.NewCRLEventPublisher(&coreeventpub.CloudEventPublisher{
		Publisher: pub,
		ServiceID: serviceID,
		Logger:    lMessaging,
	})(crl)
	crl = auditpub.NewCRLAuditEventPublisher(*coreaudit.NewAuditPublisher(&coreeventpub.CloudEventPublisher{
		Publisher: pub,
		ServiceID: serviceID,
		Logger:    lMessaging,
	}))(crl)

	return crl, nil
}

func createSubscriberEventBus(conf config.VAconfig, crlSvc services.CRLService) error {
	lMessaging := helpers.SetupLogger(conf.SubscriberEventBus.LogLevel, "VA", "Event Bus")

	if conf.SubscriberEventBus.Enabled && !conf.SubscriberDLQEventBus.Enabled {
		lMessaging.Fatalf("Subscriber Event Bus is enabled but DLQ is not enabled. This is not supported. Exiting")
	}

	if conf.SubscriberEventBus.Enabled && conf.SubscriberDLQEventBus.Enabled {
		lMessaging.Infof("Subscriber Event Bus is enabled")

		dlqPublisher, err := coreeventbus.NewEventBusPublisher(conf.SubscriberDLQEventBus, serviceID, lMessaging)
		if err != nil {
			return fmt.Errorf("could not create Event Bus publisher: %s", err)
		}

		subscriber, err := coreeventbus.NewEventBusSubscriber(conf.SubscriberEventBus, serviceID, lMessaging)
		if err != nil {
			lMessaging.Errorf("could not generate Event Bus Subscriber: %s", err)
			return err
		}

		eventHandlers := handlers.NewVAEventHandler(lMessaging, crlSvc)
		subHandler, err := ceventbus.NewEventBusMessageHandler("VA-CA-DEFAULT", []string{"ca.#", "certificate.#"}, dlqPublisher, subscriber, lMessaging, *eventHandlers)
		if err != nil {
			return fmt.Errorf("could not create Event Bus Subscription Handler: %s", err)
		}

		err = subHandler.RunAsync()
		if err != nil {
			lMessaging.Errorf("could not run Event Bus Subscription Handler: %s", err)
			return err
		}
	}

	return nil
}

func createCRLMonitoringJob(conf config.VAconfig, crl services.CRLService) error {

	log.Infof("VA CRL Monitoring is enabled")
	lJob := helpers.SetupLogger(conf.Logs.Level, "VA", "Service")

	frequency := conf.CRLMonitoringJob.Frequency
	blindPeriod, err := jobs.GetSchedulerPeriod(frequency)
	if err != nil {
		return fmt.Errorf("could not parse scheduler period: %s", err)
	}

	monitorJob := jobs.NewVACrlMonitorJob(lJob, crl, blindPeriod)
	scheduler := jobs.NewJobScheduler(lJob, frequency, monitorJob)
	scheduler.Start()

	return nil
}
