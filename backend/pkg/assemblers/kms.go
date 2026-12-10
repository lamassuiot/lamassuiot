package assemblers

import (
	"context"
	"fmt"
	"strings"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/config"
	cebuilder "github.com/lamassuiot/lamassuiot/v4/backend/pkg/cryptoengines/builder"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/cryptomarks"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/eventbus"
	auditpub "github.com/lamassuiot/lamassuiot/v4/backend/pkg/middlewares/audit"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/middlewares/eventpub"
	otel "github.com/lamassuiot/lamassuiot/v4/backend/pkg/middlewares/otel"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/routes"
	lservices "github.com/lamassuiot/lamassuiot/v4/backend/pkg/services"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/storage/builder"
	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/keypolicy"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/cryptopolicy"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/lamassuiot/lamassuiot/v4/docs/specs"
	sdk "github.com/lamassuiot/lamassuiot/v4/sdk"
	log "github.com/sirupsen/logrus"
)

func AssembleKMSServiceWithHTTPServer(conf config.KMSConfig, serviceInfo models.APIServiceInfo) (*services.KMSService, int, error) {
	kmsService, err := AssembleKMSService(conf)
	if err != nil {
		return nil, -1, fmt.Errorf("could not assemble KMS Service. Exiting: %s", err)
	}

	lHttp := helpers.SetupLogger(conf.Server.LogLevel, "KMS", "HTTP Server")

	httpEngine := routes.NewGinEngine(lHttp)
	httpGrp := httpEngine.Group("/")
	routes.NewKMSHTTPLayer(httpGrp, *kmsService, conf.AuthzClient, lHttp)

	var openApiContent []byte
	if conf.OpenAPI.Enabled {
		openApiContent = specs.KMS
	}

	port, err := routes.RunHttpRouter(lHttp, httpEngine, conf.Server, serviceInfo, openApiContent)
	if err != nil {
		return nil, -1, fmt.Errorf("could not run KMS Service http server: %s", err)
	}

	return kmsService, port, nil
}

func AssembleKMSService(conf config.KMSConfig) (*services.KMSService, error) {
	sdk.InitOtelSDK(context.Background(), "KMS Service", conf.OtelConfig)

	lSvc := helpers.SetupLogger(conf.Logs.Level, "KMS", "Service")
	lMessage := helpers.SetupLogger(conf.PublisherEventBus.LogLevel, "KMS", "Event Bus")
	lAudit := helpers.SetupLogger(conf.PublisherEventBus.LogLevel, "KMS", "Audit Bus")

	lStorage := helpers.SetupLogger(conf.Storage.LogLevel, "KMS", "Storage")
	lCryptoEng := helpers.SetupLogger(conf.CryptoEngineConfig.LogLevel, "KMS", "CryptoEngine")

	storageEngine, kmsStorage, err := createKMSStorageInstance(lStorage, conf.Storage)
	if err != nil {
		return nil, fmt.Errorf("could not create CA storage instance: %s", err)
	}
	cryptoProfileStorage, err := storageEngine.GetCryptoProfileStorage()
	if err != nil {
		return nil, fmt.Errorf("could not get crypto profile storage: %s", err)
	}

	engines, err := createCryptoEngines(lCryptoEng, conf)
	if err != nil {
		return nil, fmt.Errorf("could not create crypto engines: %s", err)
	}

	for engineID, engine := range engines {
		logEntry := log.NewEntry(log.StandardLogger())
		if engine.Default {
			logEntry = log.WithField("subsystem-provider", "DEFAULT ENGINE")

		}

		logEntry.Infof("loaded %s engine with id %s", engine.Service.GetEngineConfig().Type, engineID)
	}

	warnDeprecatedMigrateKeysFormat(lSvc, conf.CryptoEngineConfig)
	warnCryptoPolicy(lSvc, conf.CryptoPolicy)
	restricted := conf.CryptoPolicy.EffectiveRestrictedAlgorithms()
	if err := keypolicy.Validate(restricted); err != nil {
		return nil, fmt.Errorf("crypto_policy.restricted_algorithms: %w", err)
	}
	logSystemCryptoPolicy(lSvc, restricted)

	svc, err := lservices.NewKMSService(lservices.KMSServiceBuilder{
		Logger:               lSvc,
		KMSStorage:           kmsStorage,
		CryptoEngines:        engines,
		Policy:               cryptopolicy.Policy{AllowECB: conf.CryptoPolicy.AESModes.AllowECB, AllowCBC: conf.CryptoPolicy.AESModes.AllowCBC},
		RestrictedAlgorithms: restricted,
		CryptoProfileStorage: cryptoProfileStorage,
	})
	if err != nil {
		return nil, fmt.Errorf("could not create KMS service: %v", err)
	}

	kmsSvc := svc.(*lservices.KMSServiceBackend)

	// Add OTel Middleware
	svc = otel.NewKMSOTelTracer()(svc)
	kmsSvc.SetService(svc)

	if conf.PublisherEventBus.Enabled {
		log.Infof("Event Bus is enabled")
		pub, err := eventbus.NewEventBusPublisher(conf.PublisherEventBus, "kms", lMessage)
		if err != nil {
			return nil, fmt.Errorf("could not create Event Bus publisher: %s", err)
		}

		eventPublisher := &eventpub.CloudEventPublisher{
			Publisher: pub,
			ServiceID: "kms",
			Logger:    lMessage,
		}

		auditPublisher := &eventpub.CloudEventPublisher{
			Publisher: pub,
			ServiceID: "kms",
			Logger:    lAudit,
		}

		svc = eventpub.NewKMSEventBusPublisher(eventPublisher)(svc)
		svc = auditpub.NewKMSAuditEventBusPublisher(*auditpub.NewAuditPublisher(auditPublisher))(svc)

		//this utilizes the middlewares from within the KMS service (if svc.service.func is used instead of regular svc.func)
		kmsSvc.SetService(svc)
	}

	policyState, err := storageEngine.GetKMSCryptoPolicyStateStorage()
	if err != nil {
		return nil, fmt.Errorf("could not get crypto policy state storage: %s", err)
	}
	go recomputeKeyMarks(lSvc, svc, kmsStorage, policyState, conf.CryptoPolicy.Recompute)

	return &svc, nil
}

// recomputeKeyMarks brings the crypto marks of the keys up to the system crypto policy when it changed since the last
// run. It writes through the wrapped service, so every changed key publishes its kms.metadata.update event.
func recomputeKeyMarks(logger *log.Entry, svc services.KMSService, keys storage.KMSKeysRepo, state storage.CryptoPolicyStateRepo, opts config.CryptoMarksRecompute) {
	ctx := helpers.InitJobContext(cryptoMarksJob)
	policy, err := svc.GetCryptoPolicy(ctx)
	if err != nil {
		logger.Errorf("crypto marks: could not read the system crypto policy: %s", err)
		return
	}
	target := cryptomarks.Target{
		Name: "keys",
		Page: func(ctx context.Context, bookmark string, size int) ([]cryptomarks.Object, string, error) {
			objs := []cryptomarks.Object{}
			next, err := keys.SelectAll(ctx, storage.StorageListRequest[models.Key]{
				QueryParams: &resources.QueryParameters{NextBookmark: bookmark, PageSize: size},
				ApplyFunc: func(k models.Key) {
					objs = append(objs, cryptomarks.Object{ID: k.ID, Algorithm: k.Algorithm, Size: k.Size, Metadata: k.Metadata})
				},
			})
			return objs, next, err
		},
		Patch: func(ctx context.Context, id string, patches []models.PatchOperation) error {
			_, err := svc.UpdateKeyMetadata(ctx, services.UpdateKeyMetadataInput{ID: id, Patches: patches})
			return err
		},
	}
	if _, err := cryptomarks.Recompute(ctx, logger, state, *policy, []cryptomarks.Target{target}, opts); err != nil {
		logger.Errorf("crypto marks: %s", err)
	}
}

// cryptoMarksJob is the identity the crypto marks recompute runs as, in events and audit records.
const cryptoMarksJob = "crypto-policy-recompute"

func createKMSStorageInstance(logger *log.Entry, conf cconfig.PluggableStorageEngine) (storage.StorageEngine, storage.KMSKeysRepo, error) {
	engine, err := builder.BuildStorageEngine(logger, conf)
	if err != nil {
		return nil, nil, fmt.Errorf("could not create storage engine: %s", err)
	}

	kmsStorage, err := engine.GetKMSStorage()
	if err != nil {
		return nil, nil, fmt.Errorf("could not get KMS storage: %s", err)
	}

	return engine, kmsStorage, nil
}

func createCryptoEngines(logger *log.Entry, conf config.KMSConfig) (map[string]*lservices.Engine, error) {
	engines := map[string]*lservices.Engine{}

	for _, cfg := range conf.CryptoEngineConfig.CryptoEngines {
		engine, err := cebuilder.BuildCryptoEngine(logger, cfg)

		if err != nil {
			log.Warnf("skipping engine with id %s of type %s. Can not create engine: %s", cfg.ID, cfg.Type, err)
		} else {
			engines[cfg.ID] = &lservices.Engine{
				Default: cfg.ID == conf.CryptoEngineConfig.DefaultEngine,
				Service: engine,
			}
		}
	}

	return engines, nil
}

// warnDeprecatedMigrateKeysFormat logs that crypto_engines.migrate_keys_format does nothing: the KMS identifies a key by
// the id it assigns and keeps the engine's own reference to it, so no key is renamed to its digest any more (C2). It
// reports whether the option is set.
func warnDeprecatedMigrateKeysFormat(logger *log.Entry, conf config.CryptoEngines) bool {
	if !conf.MigrateKeysFormat {
		return false
	}
	logger.Warn("crypto_engines.migrate_keys_format is deprecated and ignored: keys are no longer renamed to their digest. Remove the option from the configuration")
	return true
}

// logSystemCryptoPolicy logs the effective system crypto policy; no restriction at all is a warning.
func logSystemCryptoPolicy(logger *log.Entry, restricted []models.AlgorithmRule) {
	if len(restricted) == 0 {
		logger.Warn("system crypto policy: restricted algorithms: none (crypto_policy.restricted_algorithms is empty): weak keys such as RSA-2048 or P-256 are accepted")
		return
	}
	parts := make([]string, len(restricted))
	for i, r := range restricted {
		parts[i] = keypolicy.DescribeDeny(r)
	}
	logger.Infof("system crypto policy: restricted algorithms: %s", strings.Join(parts, ", "))
}

// warnCryptoPolicy logs each AES compatibility mode the operator turned on (C4 D3): they are weaker than GCM.
func warnCryptoPolicy(logger *log.Entry, policy config.CryptoPolicy) {
	if policy.AESModes.AllowECB {
		logger.Warn("crypto_policy.aes_modes.allow_ecb is on: AES-ECB is offered (no IV, leaks equal blocks) for keys created with ECB as their mode; use it only for clients that cannot use GCM")
	}
	if policy.AESModes.AllowCBC {
		logger.Warn("crypto_policy.aes_modes.allow_cbc is on: AES-CBC is offered (no integrity) for keys created with ECB or CBC as their mode; use it only for clients that cannot use GCM")
	}
}
