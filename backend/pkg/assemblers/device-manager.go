package assemblers

import (
	"context"
	"fmt"
	"uuid"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/controllers"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/eventbus"
	auditpub "github.com/lamassuiot/lamassuiot/v4/backend/pkg/middlewares/audit"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/middlewares/eventpub"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/routes"
	lservices "github.com/lamassuiot/lamassuiot/v4/backend/pkg/services"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/services/handlers"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/storage/builder"
	coreaudit "github.com/lamassuiot/lamassuiot/v4/core/pkg/audit"
	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	ceventbus "github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/eventbus"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	coreeventbus "github.com/lamassuiot/lamassuiot/v4/core/pkg/eventbus"
	coreeventpub "github.com/lamassuiot/lamassuiot/v4/core/pkg/eventpub"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	httpserver "github.com/lamassuiot/lamassuiot/v4/core/pkg/http/server"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/lamassuiot/lamassuiot/v4/docs/specs"
	sdk "github.com/lamassuiot/lamassuiot/v4/sdk"
	"github.com/sirupsen/logrus"
)

func AssembleDeviceManagerServiceWithHTTPServer(conf config.DeviceManagerConfig, caService services.CAService, serviceInfo models.APIServiceInfo) (*services.DeviceManagerService, int, error) {
	service, sseHub, err := AssembleDeviceManagerService(conf, caService, serviceInfo)
	if err != nil {
		return nil, -1, fmt.Errorf("could not assemble Device Manager Service. Exiting: %s", err)
	}

	lHttp := helpers.SetupLogger(conf.Server.LogLevel, "Device Manager", "HTTP Server")

	httpEngine := httpserver.NewGinEngine(lHttp, httpserver.Options{})
	httpGrp := httpEngine.Group("/")
	routes.NewDeviceManagerHTTPLayerWithSSE(httpGrp, *service, sseHub, conf.AuthzClient, lHttp)

	var openApiContent []byte
	if conf.OpenAPI.Enabled {
		openApiContent = specs.DeviceManager
	}

	port, err := httpserver.RunHTTPRouter(lHttp, httpEngine, conf.Server, serviceInfo, openApiContent, httpserver.Options{})
	if err != nil {
		return nil, -1, fmt.Errorf("could not run Device Manager http server: %s", err)
	}

	return service, port, nil
}

func AssembleDeviceManagerService(conf config.DeviceManagerConfig, caService services.CAService, serviceInfo models.APIServiceInfo) (*services.DeviceManagerService, *controllers.DeviceEventSSEHub, error) {
	serviceID := "device-manager"
	sdk.InitOtelSDK(context.Background(), "Device Manager Service", conf.OtelConfig, serviceInfo)

	lSvc := helpers.SetupLogger(conf.Logs.Level, "Device Manager", "Service")
	lStorage := helpers.SetupLogger(conf.Storage.LogLevel, "Device Manager", "Storage")

	devStorage, err := createDevicesStorageInstance(lStorage, conf.Storage)
	if err != nil {
		return nil, nil, fmt.Errorf("could not create device storage: %s", err)
	}

	svc := lservices.NewDeviceManagerService(lservices.DeviceManagerBuilder{
		Logger:         lSvc,
		DevicesStorage: devStorage,
		CAClient:       caService,
	})

	deviceSvc := svc.(*lservices.DeviceManagerServiceBackend)

	lMessaging := helpers.SetupLogger(conf.PublisherEventBus.LogLevel, "Device Manager", "Event Bus")
	lMessaging.Infof("Publisher Event Bus is enabled")

	if conf.PublisherEventBus.Enabled {
		pub, err := coreeventbus.NewEventBusPublisher(conf.PublisherEventBus, serviceID, lMessaging)
		if err != nil {
			return nil, nil, fmt.Errorf("could not create Event Bus publisher: %s", err)
		}

		lAudit := helpers.SetupLogger(conf.PublisherEventBus.LogLevel, "Device Manager", "Audit Bus")

		svc = eventpub.NewDeviceEventPublisher(&coreeventpub.CloudEventPublisher{
			Publisher: pub,
			ServiceID: serviceID,
			Logger:    lMessaging,
		})(svc)

		svc = auditpub.NewDeviceAuditEventPublisher(*coreaudit.NewAuditPublisher(&coreeventpub.CloudEventPublisher{
			Publisher: pub,
			ServiceID: serviceID,
			Logger:    lAudit,
		}))(svc)

		//this utilizes the middlewares from within the DeviceManager service (if svc.service.func is used instead of regular svc.func)
		deviceSvc.SetService(svc)
	}

	var sseHub *controllers.DeviceEventSSEHub

	if conf.SSEEnabled && !conf.SubscriberEventBus.Enabled {
		return nil, nil, fmt.Errorf("SSEEnabled requires SubscriberEventBus to be enabled")
	}

	if conf.SubscriberEventBus.Enabled {
		if !conf.SubscriberDLQEventBus.Enabled {
			lMessaging.Fatalf("Subscriber Event Bus is enabled but DLQ is not enabled. This is not supported. Exiting")
		} else {
			dlqPublisher, err := coreeventbus.NewEventBusPublisher(conf.SubscriberDLQEventBus, serviceID, lMessaging)
			if err != nil {
				return nil, nil, fmt.Errorf("could not create Event Bus publisher: %s", err)
			}

			lMessaging := helpers.SetupLogger(conf.SubscriberEventBus.LogLevel, "Device Manager", "Event Bus")
			lMessaging.Infof("Subscriber Event Bus is enabled")

			subscriber, err := coreeventbus.NewEventBusSubscriber(conf.SubscriberEventBus, serviceID, lMessaging)
			if err != nil {
				lMessaging.Errorf("could not generate Event Bus Subscriber: %s", err)
				return nil, nil, err
			}

			// Existing handler: react to certificate events to update device identity slots
			eventHandlers := handlers.NewDeviceEventHandler(lMessaging, svc)
			subHandler, err := ceventbus.NewEventBusMessageHandler("DeviceManager-DEFAULT", []string{"certificate.#"}, dlqPublisher, subscriber, lMessaging, *eventHandlers)
			if err != nil {
				return nil, nil, fmt.Errorf("could not create Event Bus Subscription Handler: %s", err)
			}

			if err := subHandler.RunAsync(); err != nil {
				lMessaging.Errorf("could not run Event Bus Subscription Handler: %s", err)
				return nil, nil, err
			}

			// SSE hub: only create when SSE is enabled
			if conf.SSEEnabled {
				lSSE := helpers.SetupLogger(conf.SubscriberEventBus.LogLevel, "Device Manager", "SSE Hub")
				sseMaxSubscribers, sseMaxStreamDuration, err := conf.ValidatedSSELimits()
				if err != nil {
					return nil, nil, err
				}
				sseHub = controllers.NewDeviceEventSSEHub(lSSE, controllers.DeviceEventSSEHubOptions{
					MaxSubscribers:    sseMaxSubscribers,
					MaxStreamDuration: sseMaxStreamDuration,
				})

				// SSE needs fan-out across instances: every instance with connected
				// SSE clients must receive every device.* event. With the underlying
				// AMQP pubsub, serviceID becomes the queue suffix and instances
				// sharing it form a competing-consumer group — only one instance
				// would get each event, leaving SSE clients on the others silent.
				// Append a per-process UUID so each instance binds its own queue
				// to the exchange and they all receive the broadcast.
				//
				// On AMQP the queue is auto-delete with a 1 h x-expires: after a crash
				// the broker drops the dead connection (immediately or after the
				// heartbeat timeout) and auto-delete removes the queue then; x-expires
				// covers never-consumed queues and broker restarts. On AWS SQS the
				// other processes delete it once its heartbeat tag stops (ephemeral_queues).
				sseServiceID := fmt.Sprintf("%s-sse-%s", serviceID, uuid.NewV7().String())
				sseSubscriber, err := eventbus.NewEventBusEphemeralSubscriber(conf.SubscriberEventBus, sseServiceID, lSSE)
				if err != nil {
					err = fmt.Errorf("subscriber_event_bus: %w", err)
					lSSE.Errorf("could not generate SSE Event Bus Subscriber: %s", err)
					return nil, nil, err
				}

				sseEventHandlers := handlers.NewDeviceEventSSEHandler(lSSE, sseHub)
				sseSubHandler, err := ceventbus.NewEventBusMessageHandler("DeviceManager-SSE", []string{"device.#"}, dlqPublisher, sseSubscriber, lSSE, *sseEventHandlers)
				if err != nil {
					return nil, nil, fmt.Errorf("could not create SSE Event Bus Subscription Handler: %s", err)
				}

				if err := sseSubHandler.RunAsync(); err != nil {
					lSSE.Errorf("could not run SSE Event Bus Subscription Handler: %s", err)
					return nil, nil, err
				}

				lSSE.Infof("SSE hub started, listening for device.# events")
			} else {
				lMessaging.Infof("SSE is disabled by configuration")
			}
		}
	}

	return &svc, sseHub, nil
}

func createDevicesStorageInstance(logger *logrus.Entry, conf cconfig.PluggableStorageEngine) (storage.DeviceManagerRepo, error) {
	storage, err := builder.BuildStorageEngine(logger, conf)
	if err != nil {
		return nil, fmt.Errorf("could not create storage engine: %s", err)
	}
	deviceStorage, err := storage.GetDeviceStorage()
	if err != nil {
		return nil, fmt.Errorf("could not get device storage: %s", err)
	}
	return deviceStorage, nil
}
