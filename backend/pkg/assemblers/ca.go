package assemblers

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/cryptomarks"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/eventbus"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/jobs"
	auditpub "github.com/lamassuiot/lamassuiot/v4/backend/pkg/middlewares/audit"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/middlewares/eventpub"
	otel "github.com/lamassuiot/lamassuiot/v4/backend/pkg/middlewares/otel"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/routes"
	lservices "github.com/lamassuiot/lamassuiot/v4/backend/pkg/services"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/storage/builder"
	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/lamassuiot/lamassuiot/v4/docs/specs"
	sdk "github.com/lamassuiot/lamassuiot/v4/sdk"
	log "github.com/sirupsen/logrus"
)

func AssembleCAServiceWithHTTPServer(conf config.CAConfig, kmsSDK services.KMSService, serviceInfo models.APIServiceInfo) (*services.CAService, *jobs.JobScheduler, int, error) {
	caService, scheduler, err := AssembleCAService(conf, kmsSDK)
	if err != nil {
		return nil, nil, -1, fmt.Errorf("could not assemble CA Service. Exiting: %s", err)
	}

	lHttp := helpers.SetupLogger(conf.Server.LogLevel, "CA", "HTTP Server")

	httpEngine := routes.NewGinEngine(lHttp)
	httpGrp := httpEngine.Group("/")
	routes.NewCAHTTPLayer(httpGrp, *caService, conf.AuthzClient, lHttp)

	var openApiContent []byte
	if conf.OpenAPI.Enabled {
		openApiContent = specs.CA
	}

	port, err := routes.RunHttpRouter(lHttp, httpEngine, conf.Server, serviceInfo, openApiContent)
	if err != nil {
		return nil, nil, -1, fmt.Errorf("could not run CA Service http server: %s", err)
	}

	return caService, scheduler, port, nil
}

func AssembleCAService(conf config.CAConfig, kmsSDK services.KMSService) (*services.CAService, *jobs.JobScheduler, error) {
	sdk.InitOtelSDK(context.Background(), "CA Service", conf.OtelConfig)

	lSvc := helpers.SetupLogger(conf.Logs.Level, "CA", "Service")
	lMessage := helpers.SetupLogger(conf.PublisherEventBus.LogLevel, "CA", "Event Bus")
	lAudit := helpers.SetupLogger(conf.PublisherEventBus.LogLevel, "CA", "Audit Bus")

	lStorage := helpers.SetupLogger(conf.Storage.LogLevel, "CA", "Storage")
	lMonitor := helpers.SetupLogger(conf.Logs.Level, "CA", "Crypto Monitoring")

	caStorage, certStorage, issuerProfilesStorage, policyState, err := createCAStorageInstance(lStorage, conf.Storage)
	if err != nil {
		return nil, nil, fmt.Errorf("could not create CA storage instance: %s", err)
	}

	svc, err := lservices.NewCAService(lservices.CAServiceBuilder{
		Logger:                 lSvc,
		KMSService:             kmsSDK,
		CAStorage:              caStorage,
		CertificateStorage:     certStorage,
		IssuanceProfileStorage: issuerProfilesStorage,
		VAServerDomains:        conf.VAServerDomains,
		AllowCascadeDelete:     conf.AllowCascadeDelete,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("could not create CA service: %v", err)
	}

	caSvc := svc.(*lservices.CAServiceBackend)

	// Add OTel middleware
	svc = otel.NewCAOTelTracer()(svc)
	caSvc.SetService(svc)

	if conf.PublisherEventBus.Enabled {
		log.Infof("Event Bus is enabled")
		pub, err := eventbus.NewEventBusPublisher(conf.PublisherEventBus, "ca", lMessage)
		if err != nil {
			return nil, nil, fmt.Errorf("could not create Event Bus publisher: %s", err)
		}

		eventPublisher := &eventpub.CloudEventPublisher{
			Publisher: pub,
			ServiceID: "ca",
			Logger:    lMessage,
		}

		auditPublisher := &eventpub.CloudEventPublisher{
			Publisher: pub,
			ServiceID: "ca",
			Logger:    lAudit,
		}

		svc = eventpub.NewCAEventBusPublisher(eventPublisher)(svc)
		svc = auditpub.NewCAAuditEventBusPublisher(*auditpub.NewAuditPublisher(auditPublisher))(svc)

		//this utilizes the middlewares from within the CA service (if svc.service.func is used instead of regular svc.func)
		caSvc.SetService(svc)
	}

	var scheduler *jobs.JobScheduler
	if conf.CertificateMonitoringJob.Enabled {
		log.Infof("Crypto Monitoring is enabled")
		monitorJob := jobs.NewCryptoMonitor(svc, lMonitor)
		scheduler = jobs.NewJobScheduler(lMonitor, conf.CertificateMonitoringJob.Frequency, monitorJob)
		scheduler.Start()
	}

	go recomputeCAMarks(lSvc, caSvc, svc, caStorage, certStorage, policyState, conf.CryptoPolicy.Recompute)

	return &svc, scheduler, nil
}

func createCAStorageInstance(logger *log.Entry, conf cconfig.PluggableStorageEngine) (storage.CACertificatesRepo, storage.CertificatesRepo, storage.IssuanceProfileRepo, storage.CryptoPolicyStateRepo, error) {
	engine, err := builder.BuildStorageEngine(logger, conf)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("could not create storage engine: %s", err)
	}

	caStorage, err := engine.GetCAStorage()
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("could not get CA storage: %s", err)
	}

	certStorage, err := engine.GetCertStorage()
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("could not get Cert storage: %s", err)
	}

	issuanceProfileStorage, err := engine.GetIssuanceProfileStorage()
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("could not get Issuance Profile storage: %s", err)
	}

	policyState, err := engine.GetCACryptoPolicyStateStorage()
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("could not get crypto policy state storage: %s", err)
	}

	return caStorage, certStorage, issuanceProfileStorage, policyState, nil
}

// caCryptoMarksRetry is how long the CA waits before asking the KMS for the system crypto policy again.
const caCryptoMarksRetry = 10 * time.Second

// recomputeCAMarks keeps the crypto marks of the certificates and CAs up to the system crypto policy the KMS serves: once
// the policy can be read, at startup, and again whenever its hash changes. Every write goes through the wrapped service,
// so each changed object publishes its metadata update event and audit record.
// cryptoPolicySource is the CA's cached view of the system crypto policy.
type cryptoPolicySource interface {
	CryptoPolicy(ctx context.Context) (*models.CryptoPolicy, error)
	OnCryptoPolicyChange(fn func(models.CryptoPolicy))
}

func recomputeCAMarks(logger *log.Entry, caSvc cryptoPolicySource, svc services.CAService, cas storage.CACertificatesRepo,
	certs storage.CertificatesRepo, state storage.CryptoPolicyStateRepo, opts config.CryptoMarksRecompute) {
	ctx := helpers.InitJobContext(cryptoMarksJob)
	targets := []cryptomarks.Target{
		{
			Name: "certificates",
			Page: func(ctx context.Context, bookmark string, size int) ([]cryptomarks.Object, string, error) {
				objs := []cryptomarks.Object{}
				next, err := certs.SelectAll(ctx, storage.StorageListRequest[models.Certificate]{
					QueryParams: &resources.QueryParameters{NextBookmark: bookmark, PageSize: size},
					ApplyFunc: func(c models.Certificate) {
						objs = append(objs, certificateMarkObject(c.SerialNumber, c, c.Metadata))
					},
				})
				return objs, next, err
			},
			Patch: func(ctx context.Context, id string, patches []models.PatchOperation) error {
				_, err := svc.UpdateCertificateMetadata(ctx, services.UpdateCertificateMetadataInput{SerialNumber: id, Patches: patches})
				return err
			},
		},
		{
			Name: "cas",
			Page: func(ctx context.Context, bookmark string, size int) ([]cryptomarks.Object, string, error) {
				objs := []cryptomarks.Object{}
				next, err := cas.SelectAll(ctx, storage.StorageListRequest[models.CACertificate]{
					QueryParams: &resources.QueryParameters{NextBookmark: bookmark, PageSize: size},
					ApplyFunc: func(ca models.CACertificate) {
						objs = append(objs, certificateMarkObject(ca.ID, ca.Certificate, ca.Metadata))
					},
				})
				return objs, next, err
			},
			Patch: func(ctx context.Context, id string, patches []models.PatchOperation) error {
				_, err := svc.UpdateCAMetadata(ctx, services.UpdateCAMetadataInput{CAID: id, Patches: patches})
				return err
			},
		},
	}

	var mu sync.Mutex
	run := func() {
		mu.Lock()
		defer mu.Unlock()
		for {
			policy, err := caSvc.CryptoPolicy(ctx)
			if err == nil {
				var sum cryptomarks.Summary
				sum, err = cryptomarks.Recompute(ctx, logger, state, *policy, targets, opts)
				if err == nil && sum.Ran {
					// The policy may have changed while this run went through every object: go again until the
					// marks follow the policy in force.
					if latest, lerr := caSvc.CryptoPolicy(ctx); lerr == nil && latest.Hash != policy.Hash {
						continue
					}
					return
				}
			}
			if err != nil {
				logger.Warnf("crypto marks: %s; retrying in %s", err, caCryptoMarksRetry)
			}
			time.Sleep(caCryptoMarksRetry)
		}
	}

	// Registered before the first run, so a change the request path notices meanwhile is not dropped.
	caSvc.OnCryptoPolicyChange(func(models.CryptoPolicy) { go run() })
	run()
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		// Refreshing the cached policy calls the callback above when its hash changed.
		_, _ = caSvc.CryptoPolicy(ctx)
	}
}

// certificateMarkObject is what the recompute needs of a certificate: its id, the spec of its public key and metadata.
func certificateMarkObject(id string, c models.Certificate, metadata map[string]any) cryptomarks.Object {
	o := cryptomarks.Object{ID: id, Metadata: metadata}
	if c.Certificate != nil {
		o.Algorithm, o.Size = lservices.PublicKeySpec(c.Certificate.PublicKey)
	}
	return o
}
