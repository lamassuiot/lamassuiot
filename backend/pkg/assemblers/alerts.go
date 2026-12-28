package assemblers

import (
	"context"
	"fmt"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/routes"
	lservices "github.com/lamassuiot/lamassuiot/v4/backend/pkg/services"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/services/handlers"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/storage/builder"
	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	ceventbus "github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/eventbus"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	coreeventbus "github.com/lamassuiot/lamassuiot/v4/core/pkg/eventbus"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	httpserver "github.com/lamassuiot/lamassuiot/v4/core/pkg/http/server"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/lamassuiot/lamassuiot/v4/docs/specs"
	sdk "github.com/lamassuiot/lamassuiot/v4/sdk"
	log "github.com/sirupsen/logrus"
)

func AssembleAlertsServiceWithHTTPServer(conf config.AlertsConfig, serviceInfo models.APIServiceInfo) (*services.AlertsService, int, error) {
	service, err := AssembleAlertsService(conf, serviceInfo)
	if err != nil {
		return nil, -1, fmt.Errorf("could not assemble Alerts Service. Exiting: %s", err)
	}

	lHttp := helpers.SetupLogger(conf.Server.LogLevel, "Alerts", "HTTP Server")

	httpEngine := httpserver.NewGinEngine(lHttp, httpserver.Options{})
	httpGrp := httpEngine.Group("/")
	routes.NewAlertsHTTPLayer(lHttp, httpGrp, *service, conf.AuthzClient)

	var openApiContent []byte
	if conf.OpenAPI.Enabled {
		openApiContent = specs.Alerts
	}

	port, err := httpserver.RunHTTPRouter(lHttp, httpEngine, conf.Server, serviceInfo, openApiContent, httpserver.Options{})
	if err != nil {
		return nil, -1, fmt.Errorf("could not run Alerts http server: %s", err)
	}

	return service, port, nil
}

func AssembleAlertsService(conf config.AlertsConfig, serviceInfo models.APIServiceInfo) (*services.AlertsService, error) {
	sdk.InitOtelSDK(context.Background(), "Alerts Service", conf.OtelConfig, serviceInfo)

	lSvc := helpers.SetupLogger(conf.Logs.Level, "Alerts", "Service")
	lMessaging := helpers.SetupLogger(conf.SubscriberEventBus.LogLevel, "Alerts", "Event Bus")
	lStorage := helpers.SetupLogger(conf.Storage.LogLevel, "Alerts", "Storage")

	subStorage, eventStore, err := createAlertsStorageInstance(lStorage, conf.Storage)
	if err != nil {
		return nil, fmt.Errorf("could not create alerts storage instance: %s", err)
	}

	svc := lservices.NewAlertsService(lservices.AlertsServiceBuilder{
		Logger:           lSvc,
		SubsStorage:      subStorage,
		EventStorage:     eventStore,
		SmtpServerConfig: conf.SMTPConfig,
	})

	if conf.SubscriberEventBus.Enabled {
		if !conf.SubscriberDLQEventBus.Enabled {
			lMessaging.Fatalf("Subscriber Event Bus is enabled but DLQ is not enabled. This is not supported. Exiting")
		} else {
			log.Infof("Event Bus is enabled")

			dlqPublisher, err := coreeventbus.NewEventBusPublisher(conf.SubscriberDLQEventBus, "alerts", lMessaging)
			if err != nil {
				return nil, fmt.Errorf("could not create Event Bus publisher: %s", err)
			}

			subscriber, err := coreeventbus.NewEventBusSubscriber(conf.SubscriberEventBus, "alerts", lMessaging)
			if err != nil {
				lMessaging.Errorf("could not generate Event Bus Subscriber: %s", err)
				return nil, err
			}

			eventHandlers := handlers.NewAlertsEventHandler(lMessaging, svc)
			subHandler, err := ceventbus.NewEventBusMessageHandler(models.AlertManagerServiceName, []string{"#"}, dlqPublisher, subscriber, lMessaging, *eventHandlers)
			if err != nil {
				return nil, fmt.Errorf("could not create Event Bus Subscription Handler: %s", err)
			}

			if err := subHandler.RunAsync(); err != nil {
				lMessaging.Errorf("could not run Event Bus Subscription Handler: %s", err)
				return nil, err
			}
		}
	}

	return &svc, nil
}

func createAlertsStorageInstance(logger *log.Entry, conf cconfig.PluggableStorageEngine) (storage.SubscriptionsRepository, storage.EventRepository, error) {
	engine, err := builder.BuildStorageEngine(logger, conf)
	if err != nil {
		return nil, nil, fmt.Errorf("could not create storage engine: %s", err)
	}

	subStore, err := engine.GetSubscriptionsStorage()
	if err != nil {
		return nil, nil, fmt.Errorf("could not get subscriptions storage: %s", err)
	}

	eventsStore, err := engine.GetEventsStorage()
	if err != nil {
		return nil, nil, fmt.Errorf("could not get event storage: %s", err)
	}

	return subStore, eventsStore, nil
}
