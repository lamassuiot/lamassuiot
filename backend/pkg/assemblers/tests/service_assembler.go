package tests

import (
	"context"
	"crypto/elliptic"
	"fmt"
	"log"
	"maps"
	"net"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/gin-gonic/gin"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/assemblers"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/config"
	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/edition"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/lamassuiot/lamassuiot/v4/sdk"
	"github.com/lamassuiot/lamassuiot/v4/shared/subsystems/pkg/test/subsystems"
	"gorm.io/gorm"
)

type TestServiceBuilder struct {
	withEventBus         bool
	withVault            bool
	withDatabase         []string
	storageProvider      string
	withMonitor          bool
	withService          []Service
	withSmtp             *config.SMTPServer
	allowCascadeDelete   bool
	cascadeDeleteExplSet bool
}

// sharedStorageSubsystems caches, per provider, the storage subsystem that
// the tests of a package share. PostgreSQL is not cached here.
var sharedStorageSubsystems struct {
	sync.Mutex
	backends map[string]*subsystems.SubsystemBackend
}

func (b TestServiceBuilder) WithEventBus() TestServiceBuilder {
	b.withEventBus = true
	return b
}

func (b TestServiceBuilder) WithVault() TestServiceBuilder {
	b.withVault = true
	return b
}

func (b TestServiceBuilder) WithDatabase(dbs ...string) TestServiceBuilder {
	b.withDatabase = dbs
	return b
}

// WithStorageProvider selects the database provider used by the test
// assembler. When omitted, LAMASSU_TEST_STORAGE_PROVIDER is used, defaulting
// to PostgreSQL.
func (b TestServiceBuilder) WithStorageProvider(provider string) TestServiceBuilder {
	b.storageProvider = provider
	return b
}

func (b TestServiceBuilder) WithMonitor() TestServiceBuilder {
	b.withMonitor = true
	return b
}

func (b TestServiceBuilder) WithService(services ...Service) TestServiceBuilder {
	b.withService = services
	return b
}

func (b TestServiceBuilder) WithSmtp(smtp *config.SMTPServer) TestServiceBuilder {
	b.withSmtp = smtp
	return b
}

func (b TestServiceBuilder) WithCascadeDelete(allow bool) TestServiceBuilder {
	b.allowCascadeDelete = allow
	b.cascadeDeleteExplSet = true
	return b
}

func (b TestServiceBuilder) Build(t *testing.T) (*TestServer, error) {
	var err error
	eventBusConf := &TestEventBusConfig{
		Config: cconfig.EventBusEngine{
			Enabled: false,
		},
	}
	if b.withEventBus {
		eventBusConf, err = PrepareRabbitMQForTest()
		if err != nil {
			t.Fatalf("could not prepare RabbitMQ test server: %s", err)
		}
	}

	provider, err := configuredTestStorageProvider(b.storageProvider)
	if err != nil {
		t.Fatalf("could not configure test storage provider: %s", err)
	}
	storageConfig, err := PrepareStorageForTest(provider, b.withDatabase)
	if err != nil {
		t.Fatalf("could not prepare %s test storage server: %s", provider, err)
	}
	if provider != "postgres" && storageConfig.BeforeEach != nil {
		if err := storageConfig.BeforeEach(); err != nil {
			t.Fatalf("could not reset %s test database before building server: %s", provider, err)
		}
	}

	cryptoEngines := []CryptoEngine{GOLANG}
	if b.withVault {
		cryptoEngines = append(cryptoEngines, VAULT)
	}

	cryptoConfig := PrepareCryptoEnginesForTest(cryptoEngines)

	if b.withService == nil {
		b.withService = []Service{CA}
	}

	testServer, err := AssembleServices(storageConfig, eventBusConf, cryptoConfig, b.withSmtp, b.withService, b.withMonitor, b.allowCascadeDelete)
	if err != nil {
		t.Fatalf("could not assemble Server with HTTP server: %s", err)
	}

	t.Cleanup(testServer.AfterSuite)

	return testServer, nil
}

func (b TestServiceBuilder) BuildSuite() (*TestServer, error) {
	var err error
	eventBusConf := &TestEventBusConfig{
		Config: cconfig.EventBusEngine{
			Enabled: false,
		},
	}
	if b.withEventBus {
		eventBusConf, err = PrepareRabbitMQForTest()
		if err != nil {
			return nil, fmt.Errorf("could not prepare RabbitMQ test server: %s", err)
		}
	}

	provider, err := configuredTestStorageProvider(b.storageProvider)
	if err != nil {
		return nil, fmt.Errorf("could not configure test storage provider: %w", err)
	}
	storageConfig, err := PrepareStorageForTest(provider, b.withDatabase)
	if err != nil {
		return nil, fmt.Errorf("could not prepare %s test storage server: %w", provider, err)
	}

	cryptoEngines := []CryptoEngine{GOLANG}
	if b.withVault {
		cryptoEngines = append(cryptoEngines, VAULT)
	}

	cryptoConfig := PrepareCryptoEnginesForTest(cryptoEngines)

	if b.withService == nil {
		b.withService = []Service{CA}
	}

	return AssembleServices(storageConfig, eventBusConf, cryptoConfig, b.withSmtp, b.withService, b.withMonitor, b.allowCascadeDelete)
}

type CryptoEngine int

const (
	_ CryptoEngine = iota
	GOLANG
	VAULT
	AWS_SECRETS
	AWS_KMS
)

type Service int

const (
	_ Service = iota
	KMS
	CA
	DEVICE_MANAGER
	VA
	DMS_MANAGER
	ALERTS
)

type TestEventBusConfig struct {
	Config     cconfig.EventBusEngine
	BeforeEach func() error
	AfterSuite func()
}

type TestStorageEngineConfig struct {
	Config     cconfig.PluggableStorageEngine
	BeforeEach func() error
	AfterSuite func()
	// OpenGORM opens a connection to the test database. Only storage
	// subsystems shared across tests set it.
	OpenGORM func(ctx context.Context) (*gorm.DB, error)
}

type TestCryptoEngineConfig struct {
	Config     config.CryptoEngines
	BeforeEach func() error
	AfterSuite func()
}

type KMSTestServer struct {
	Service    services.KMSService
	HttpKMSSDK services.KMSService
	BeforeEach func() error
	AfterSuite func()
}
type CATestServer struct {
	Service    services.CAService
	HttpCASDK  services.CAService
	BeforeEach func() error
	AfterSuite func()
}

type DMSManagerTestServer struct {
	Port                 int
	Service              services.DMSManagerService
	HttpDeviceManagerSDK services.DMSManagerService
	BeforeEach           func() error
	AfterSuite           func()
}

type DeviceManagerTestServer struct {
	Service              services.DeviceManagerService
	HttpDeviceManagerSDK services.DeviceManagerService
	BeforeEach           func() error
	AfterSuite           func()
}

type VATestServer struct {
	HttpServerURL string
	CRLService    services.CRLService
	HttpCASDK     services.CAService
	HttpVASDK     services.VAService
	BeforeEach    func() error
	AfterSuite    func()
}

type AlertsTestServer struct {
	Port                 int
	Service              services.AlertsService
	HttpAlertsManagerSDK services.AlertsService
	BeforeEach           func() error
	AfterSuite           func()
}

type TestServer struct {
	KMS           *KMSTestServer
	CA            *CATestServer
	VA            *VATestServer
	DeviceManager *DeviceManagerTestServer
	DMSManager    *DMSManagerTestServer
	Alerts        *AlertsTestServer

	EventBus      *TestEventBusConfig
	Storage       *TestStorageEngineConfig
	CryptoEngines *TestCryptoEngineConfig

	BeforeEach func() error
	AfterSuite func()
}

func PrepareRabbitMQForTest() (*TestEventBusConfig, error) {
	rabbitmqSubsystem := subsystems.GetSubsystemBuilder[subsystems.Subsystem](subsystems.RabbitMQ)

	backend, err := rabbitmqSubsystem.Run(false)
	if err != nil {
		return nil, err
	}

	return &TestEventBusConfig{
		Config:     backend.Config.(cconfig.EventBusEngine),
		AfterSuite: backend.AfterSuite,
		BeforeEach: backend.BeforeEach,
	}, nil

}

func PreparePostgresForTest(dbs []string) (*TestStorageEngineConfig, error) {
	postgresSubsystem := subsystems.GetSubsystemBuilder[subsystems.StorageSubsystem](subsystems.Postgres)

	postgresSubsystem.Prepare(dbs)
	backend, err := postgresSubsystem.Run(false)
	if err != nil {
		return nil, err
	}

	return &TestStorageEngineConfig{
		Config:     backend.Config.(cconfig.PluggableStorageEngine),
		BeforeEach: backend.BeforeEach,
		AfterSuite: backend.AfterSuite,
	}, nil

}

// PrepareStorageForTest starts the selected database subsystem. An empty
// provider reads LAMASSU_TEST_STORAGE_PROVIDER and defaults to PostgreSQL.
// Any other provider must have registered its storage subsystem.
func PrepareStorageForTest(provider string, dbs []string) (*TestStorageEngineConfig, error) {
	provider, err := configuredTestStorageProvider(provider)
	if err != nil {
		return nil, err
	}
	if provider == "postgres" {
		return PreparePostgresForTest(dbs)
	}
	return prepareSharedStorageForTest(provider)
}

func configuredTestStorageProvider(provider string) (string, error) {
	if strings.TrimSpace(provider) == "" {
		provider = os.Getenv("LAMASSU_TEST_STORAGE_PROVIDER")
	}
	provider = strings.ToLower(strings.TrimSpace(provider))
	switch provider {
	case "", "postgres", "postgresql":
		return "postgres", nil
	}
	if _, ok := subsystems.LookupSubsystemBuilder[subsystems.StorageSubsystem](subsystems.SubsystemProvider(provider)); !ok {
		return "", unregisteredTestStorageProvider(provider)
	}
	return provider, nil
}

func unregisteredTestStorageProvider(provider string) error {
	if err := edition.EnterpriseOnlyError("test storage", provider); err != nil {
		return err
	}
	return fmt.Errorf("test storage provider %q is not registered", provider)
}

// prepareSharedStorageForTest starts the storage subsystem registered for
// provider once per test package and reuses it afterwards.
func prepareSharedStorageForTest(provider string) (*TestStorageEngineConfig, error) {
	sharedStorageSubsystems.Lock()
	defer sharedStorageSubsystems.Unlock()
	if backend, ok := sharedStorageSubsystems.backends[provider]; ok {
		return sharedStorageConfig(backend), nil
	}

	storageSubsystem, ok := subsystems.LookupSubsystemBuilder[subsystems.StorageSubsystem](subsystems.SubsystemProvider(provider))
	if !ok {
		return nil, unregisteredTestStorageProvider(provider)
	}
	if err := storageSubsystem.Prepare(nil); err != nil {
		return nil, err
	}
	backend, err := storageSubsystem.Run(false)
	if err != nil {
		return nil, err
	}

	if sharedStorageSubsystems.backends == nil {
		sharedStorageSubsystems.backends = map[string]*subsystems.SubsystemBackend{}
	}
	sharedStorageSubsystems.backends[provider] = backend
	return sharedStorageConfig(backend), nil
}

func sharedStorageConfig(backend *subsystems.SubsystemBackend) *TestStorageEngineConfig {
	return &TestStorageEngineConfig{
		Config:     backend.Config.(cconfig.PluggableStorageEngine),
		BeforeEach: backend.BeforeEach,
		OpenGORM:   backend.OpenGORM,
	}
}

// CleanupSharedStorageForTest closes the storage containers cached for this
// test package. Call it once from TestMain after the suite has finished.
func CleanupSharedStorageForTest() {
	sharedStorageSubsystems.Lock()
	defer sharedStorageSubsystems.Unlock()
	for provider, backend := range sharedStorageSubsystems.backends {
		delete(sharedStorageSubsystems.backends, provider)
		if backend.AfterSuite != nil {
			backend.AfterSuite()
		}
	}
}

func PrepareCryptoEnginesForTest(engines []CryptoEngine) *TestCryptoEngineConfig {
	beforeEachActions := []func() error{}
	afterSuiteActions := []func(){}

	cryptoEngineConf := config.CryptoEngines{
		LogLevel:          cconfig.Info,
		DefaultEngine:     "filesystem-1",
		MigrateKeysFormat: true,
		CryptoEngines:     []cconfig.CryptoEngineConfig{},
	}

	fsid := fmt.Sprintf("/tmp/%s", uuid.NewV7().String())

	fsconfig := cconfig.CryptoEngineConfig{
		ID:       "filesystem-1",
		Metadata: map[string]any{},
		Type:     cconfig.FilesystemProvider,
		Config: map[string]any{
			"storage_directory": fsid,
		},
	}

	cryptoEngineConf.CryptoEngines = append(cryptoEngineConf.CryptoEngines, fsconfig)

	beforeEachActions = append(beforeEachActions, func() error {
		return nil
	})
	afterSuiteActions = append(afterSuiteActions, func() {
		os.RemoveAll(fsid)
	})

	if slices.Contains(engines, VAULT) {
		backend, err := subsystems.GetSubsystemBuilder[subsystems.Subsystem](subsystems.Vault).Run(false)
		if err != nil {
			panic(fmt.Sprintf("could not run Vault subsystem: %s", err))
		}

		cryptoEngineConf.CryptoEngines = append(cryptoEngineConf.CryptoEngines, backend.Config.(cconfig.CryptoEngineConfig))

		beforeEachActions = append(beforeEachActions, backend.BeforeEach)
		afterSuiteActions = append(afterSuiteActions, backend.AfterSuite)
	}

	beforeEach := func() error {
		for _, action := range beforeEachActions {
			err := action()
			if err != nil {
				return err
			}
		}
		return nil
	}

	afterSuite := func() {
		for _, action := range afterSuiteActions {
			action()
		}
	}

	return &TestCryptoEngineConfig{
		Config:     cryptoEngineConf,
		BeforeEach: beforeEach,
		AfterSuite: afterSuite,
	}
}

func BuildKMSTestServer(storageEngine *TestStorageEngineConfig, cryptoEngines *TestCryptoEngineConfig, eventBus *TestEventBusConfig, monitor bool, allowCascadeDelete bool) (*KMSTestServer, error) {
	storageEngine.Config.LogLevel = cconfig.Trace

	svc, port, err := assemblers.AssembleKMSServiceWithHTTPServer(config.KMSConfig{
		Logs: cconfig.Logging{
			Level: cconfig.Debug,
		},
		Server: cconfig.HttpServer{
			LogLevel:           cconfig.Debug,
			HealthCheckLogging: false,
			Protocol:           cconfig.HTTP,
		},
		CryptoEngineConfig: cryptoEngines.Config,
		PublisherEventBus:  eventBus.Config,
		Storage:            storageEngine.Config,
	}, models.APIServiceInfo{
		Version:   "test",
		BuildSHA:  "-",
		BuildTime: "-",
	})

	if err != nil {
		return nil, fmt.Errorf("could not assemble KMS with HTTP server: %s", err)
	}

	return &KMSTestServer{
		Service:    *svc,
		HttpKMSSDK: sdk.NewHttpKMSClient(NewTestHTTPClient(), fmt.Sprintf("http://127.0.0.1:%d", port)),
		BeforeEach: func() error {
			return nil
		},
		AfterSuite: func() {},
	}, nil
}

func BuildCATestServer(storageEngine *TestStorageEngineConfig, eventBus *TestEventBusConfig, monitor bool, allowCascadeDelete bool, kmsTestServer KMSTestServer) (*CATestServer, error) {
	storageEngine.Config.LogLevel = cconfig.Trace

	svc, scheduler, port, err := assemblers.AssembleCAServiceWithHTTPServer(config.CAConfig{
		Logs: cconfig.Logging{
			Level: cconfig.Debug,
		},
		Server: cconfig.HttpServer{
			LogLevel:           cconfig.Debug,
			HealthCheckLogging: false,
			Protocol:           cconfig.HTTP,
		},
		PublisherEventBus: eventBus.Config,
		Storage:           storageEngine.Config,
		CertificateMonitoringJob: cconfig.MonitoringJob{
			Enabled:   monitor,
			Frequency: "1s",
		},
		VAServerDomains:    []string{"dev.lamassu.test/api/va"},
		AllowCascadeDelete: allowCascadeDelete,
	}, kmsTestServer.HttpKMSSDK, models.APIServiceInfo{
		Version:   "test",
		BuildSHA:  "-",
		BuildTime: "-",
	})

	if err != nil {
		return nil, fmt.Errorf("could not assemble CA with HTTP server: %s", err)
	}

	return &CATestServer{
		Service:   *svc,
		HttpCASDK: sdk.NewHttpCAClient(NewTestHTTPClient(), fmt.Sprintf("http://127.0.0.1:%d", port)),
		BeforeEach: func() error {
			return nil
		},
		AfterSuite: func() {
			if scheduler != nil {
				scheduler.Stop()
			}
		},
	}, nil
}

func BuildDeviceManagerServiceTestServer(storageEngine *TestStorageEngineConfig, eventBus *TestEventBusConfig, caTestServer *CATestServer) (*DeviceManagerTestServer, error) {
	svc, port, err := assemblers.AssembleDeviceManagerServiceWithHTTPServer(config.DeviceManagerConfig{
		Logs: cconfig.Logging{
			Level: cconfig.Info,
		},
		Server: cconfig.HttpServer{
			LogLevel:           cconfig.Info,
			HealthCheckLogging: false,
			Protocol:           cconfig.HTTP,
		},
		PublisherEventBus:     eventBus.Config,
		SubscriberDLQEventBus: getDlqEventBusConfig(eventBus.Config),
		SubscriberEventBus:    eventBus.Config,
		Storage:               storageEngine.Config,
	}, caTestServer.HttpCASDK, models.APIServiceInfo{
		Version:   "test",
		BuildSHA:  "-",
		BuildTime: "-",
	})
	if err != nil {
		return nil, fmt.Errorf("could not assemble Device Manager Service. Exiting: %s", err)
	}

	return &DeviceManagerTestServer{
		Service:              *svc,
		HttpDeviceManagerSDK: sdk.NewHttpDeviceManagerClient(NewTestHTTPClient(), fmt.Sprintf("http://127.0.0.1:%d", port)),
		BeforeEach: func() error {
			return nil
		},
		AfterSuite: func() {
			fmt.Println("TEST CLEANUP DEVICE MANAGER")
		},
	}, nil
}

func BuildDMSManagerServiceTestServer(storageEngine *TestStorageEngineConfig, eventBus *TestEventBusConfig, caTestServer *CATestServer, deviceManagerTestServer *DeviceManagerTestServer) (*DMSManagerTestServer, error) {
	key, _ := chelpers.GenerateECDSAKey(elliptic.P256())
	crt, _ := chelpers.GenerateSelfSignedCertificate(key, "downstream")
	downstreamPath := fmt.Sprintf("/tmp/%s", crt.SerialNumber.String())
	downstreamCertPath := fmt.Sprintf("%s.crt", downstreamPath)
	downstreamKeyPath := fmt.Sprintf("%s.key", downstreamPath)

	crtPem := chelpers.CertificateToPEM(crt)
	err := os.WriteFile(downstreamCertPath, []byte(crtPem), 0600)
	if err != nil {
		return nil, fmt.Errorf("could not save downstream cert. Exiting: %s", err)
	}

	keyPem, _ := chelpers.PrivateKeyToPEM(key)
	err = os.WriteFile(downstreamKeyPath, []byte(keyPem), 0600)
	if err != nil {
		return nil, fmt.Errorf("could not save downstream cert. Exiting: %s", err)
	}

	svc, port, err := assemblers.AssembleDMSManagerServiceWithHTTPServer(config.DMSconfig{
		Logs: cconfig.Logging{
			Level: cconfig.Info,
		},
		Server: cconfig.HttpServer{
			LogLevel:           cconfig.Info,
			HealthCheckLogging: false,
			Protocol:           cconfig.HTTPS,
			CertFile:           downstreamCertPath,
			KeyFile:            downstreamKeyPath,
			Authentication: cconfig.HttpServerAuthentication{
				MutualTLS: cconfig.HttpServerMutualTLSAuthentication{
					Enabled:        true,
					ValidationMode: cconfig.Request,
				},
			},
		},
		PublisherEventBus:         eventBus.Config,
		Storage:                   storageEngine.Config,
		DownstreamCertificateFile: downstreamCertPath,
	},
		caTestServer.HttpCASDK,
		deviceManagerTestServer.Service,
		models.APIServiceInfo{
			Version:   "test",
			BuildSHA:  "-",
			BuildTime: "-",
		})
	if err != nil {
		return nil, fmt.Errorf("could not assemble DMS Manager Service. Exiting: %s", err)
	}

	return &DMSManagerTestServer{
		Port:                 port,
		Service:              *svc,
		HttpDeviceManagerSDK: sdk.NewHttpDMSManagerClient(NewTestHTTPClientInsecure(), fmt.Sprintf("https://127.0.0.1:%d", port)),
		BeforeEach: func() error {
			return nil
		},
		AfterSuite: func() {
			fmt.Println("TEST CLEANUP DMS MANAGER")
		},
	}, nil
}

func BuildVATestServer(storageEngine *TestStorageEngineConfig, eventBus *TestEventBusConfig, caTestServer *CATestServer, kmsTestServer *KMSTestServer, monitor bool) (*VATestServer, error) {
	crlSvc, _, port, err := assemblers.AssembleVAServiceWithHTTPServer(config.VAconfig{
		Logs: cconfig.Logging{
			Level: cconfig.Info,
		},
		Storage: storageEngine.Config,
		Server: cconfig.HttpServer{
			LogLevel:           cconfig.Debug,
			HealthCheckLogging: false,
			Protocol:           cconfig.HTTP,
		},
		VADomains:             []string{"dev.lamassu.test/api/va"},
		SubscriberEventBus:    eventBus.Config,
		SubscriberDLQEventBus: getDlqEventBusConfig(eventBus.Config),
		PublisherEventBus:     eventBus.Config,
		CAClient:              config.CAClient{},
		CRLMonitoringJob: cconfig.MonitoringJob{
			Enabled:   monitor,
			Frequency: "1s",
		},
		FilesystemStorage: cconfig.FSStorageConfig{
			ID:   "fs",
			Type: cconfig.LocalFilesystem,
			Config: map[string]any{
				"storage_directory": "/tmp/lamassuiot",
			},
		},
	}, caTestServer.HttpCASDK, kmsTestServer.HttpKMSSDK, models.APIServiceInfo{
		Version:   "test",
		BuildSHA:  "-",
		BuildTime: "-",
	})
	if err != nil {
		return nil, err
	}

	return &VATestServer{
		CRLService:    *crlSvc,
		HttpServerURL: fmt.Sprintf("http://127.0.0.1:%d", port),
		HttpCASDK:     caTestServer.HttpCASDK,
		HttpVASDK:     sdk.NewHttpVAClient(NewTestHTTPClient(), fmt.Sprintf("http://127.0.0.1:%d", port)),
		BeforeEach: func() error {
			return nil
		},
		AfterSuite: func() {
			fmt.Println("TEST CLEANUP VA")
		},
	}, nil
}

func BuildAlertsTestServer(storageEngine *TestStorageEngineConfig, eventBus *TestEventBusConfig, smptConfig *config.SMTPServer) (*AlertsTestServer, error) {
	if smptConfig == nil {
		smptConfig = &config.SMTPServer{}
	}
	svc, port, err := assemblers.AssembleAlertsServiceWithHTTPServer(config.AlertsConfig{
		Logs: cconfig.Logging{
			Level: cconfig.Info,
		},
		Server: cconfig.HttpServer{
			LogLevel:           cconfig.Info,
			HealthCheckLogging: false,
			Protocol:           cconfig.HTTP,
		},
		SubscriberEventBus:    eventBus.Config,
		SubscriberDLQEventBus: getDlqEventBusConfig(eventBus.Config),
		Storage:               storageEngine.Config,
		SMTPConfig:            *smptConfig,
	}, models.APIServiceInfo{
		Version:   "test",
		BuildSHA:  "-",
		BuildTime: "-",
	})
	if err != nil {
		return nil, err
	}

	return &AlertsTestServer{
		Port:                 port,
		Service:              *svc,
		HttpAlertsManagerSDK: sdk.NewHttpAlertsClient(NewTestHTTPClient(), fmt.Sprintf("http://127.0.0.1:%d", port)),
		BeforeEach: func() error {
			return nil
		},
		AfterSuite: func() {
			fmt.Println("TEST CLEANUP ALERTS")
		},
	}, nil
}

func AssembleServices(storageEngine *TestStorageEngineConfig, eventBus *TestEventBusConfig, cryptoEngines *TestCryptoEngineConfig, smtpConfig *config.SMTPServer, services []Service, monitor bool, allowCascadeDelete bool) (*TestServer, error) {
	servicesMap := make(map[Service]any)

	beforeEachActions := []func() error{}
	afterSuiteActions := []func(){}

	kmsTestServer, err := BuildKMSTestServer(storageEngine, cryptoEngines, eventBus, monitor, allowCascadeDelete)
	servicesMap[KMS] = kmsTestServer
	if err != nil {
		return nil, fmt.Errorf("could not build KMSTestServer: %s", err)
	}

	beforeEachActions = append(beforeEachActions, kmsTestServer.BeforeEach)
	afterSuiteActions = append(afterSuiteActions, kmsTestServer.AfterSuite)

	caTestServer, err := BuildCATestServer(storageEngine, eventBus, monitor, allowCascadeDelete, *kmsTestServer)
	servicesMap[CA] = caTestServer
	if err != nil {
		return nil, fmt.Errorf("could not build CATestServer: %s", err)
	}

	beforeEachActions = append(beforeEachActions, caTestServer.BeforeEach)
	afterSuiteActions = append(afterSuiteActions, caTestServer.AfterSuite)

	if slices.Contains(services, DEVICE_MANAGER) {
		deviceManagerTestServer, err := BuildDeviceManagerServiceTestServer(storageEngine, eventBus, caTestServer)
		if err != nil {
			return nil, fmt.Errorf("could not build DeviceManagerTestServer: %s", err)
		}
		servicesMap[DEVICE_MANAGER] = deviceManagerTestServer
		beforeEachActions = append(beforeEachActions, deviceManagerTestServer.BeforeEach)
		afterSuiteActions = append(afterSuiteActions, deviceManagerTestServer.AfterSuite)
	}

	if slices.Contains(services, DMS_MANAGER) {
		deviceTestServerIface, exists := servicesMap[DEVICE_MANAGER]
		if !exists {
			return nil, fmt.Errorf("could not get DeviceManagerTestServer. Make sure to also enable it")
		}

		deviceTestServer, validCasting := deviceTestServerIface.(*DeviceManagerTestServer)
		if !validCasting {
			return nil, fmt.Errorf("could not cast supposed DeviceManagerTestServer. Make sure it was created correctly")
		}

		dmsManagerTestServer, err := BuildDMSManagerServiceTestServer(storageEngine, eventBus, caTestServer, deviceTestServer)
		if err != nil {
			return nil, fmt.Errorf("could not build DMSManagerTestServer: %s", err)
		}
		servicesMap[DMS_MANAGER] = dmsManagerTestServer
		beforeEachActions = append(beforeEachActions, dmsManagerTestServer.BeforeEach)
		afterSuiteActions = append(afterSuiteActions, dmsManagerTestServer.AfterSuite)
	}

	if slices.Contains(services, VA) {
		vaTestServer, err := BuildVATestServer(storageEngine, eventBus, caTestServer, kmsTestServer, monitor)
		if err != nil {
			return nil, fmt.Errorf("could not build VATestServer: %s", err)
		}
		servicesMap[VA] = vaTestServer
		beforeEachActions = append(beforeEachActions, vaTestServer.BeforeEach)
		afterSuiteActions = append(afterSuiteActions, vaTestServer.AfterSuite)
	}

	if slices.Contains(services, ALERTS) {
		alertsTestServer, err := BuildAlertsTestServer(storageEngine, eventBus, smtpConfig)
		if err != nil {
			return nil, fmt.Errorf("could not build AlertsTestServer: %s", err)
		}
		servicesMap[ALERTS] = alertsTestServer
		beforeEachActions = append(beforeEachActions, alertsTestServer.BeforeEach)
		afterSuiteActions = append(afterSuiteActions, alertsTestServer.AfterSuite)
	}

	if eventBus.BeforeEach != nil {
		beforeEachActions = append(beforeEachActions, eventBus.BeforeEach)
	}
	if eventBus.AfterSuite != nil {
		afterSuiteActions = append(afterSuiteActions, eventBus.AfterSuite)
	}

	if storageEngine.BeforeEach != nil {
		beforeEachActions = append(beforeEachActions, storageEngine.BeforeEach)
	}
	if storageEngine.AfterSuite != nil {
		afterSuiteActions = append(afterSuiteActions, storageEngine.AfterSuite)
	}

	if cryptoEngines != nil {
		if cryptoEngines.BeforeEach != nil {
			beforeEachActions = append(beforeEachActions, cryptoEngines.BeforeEach)
		}
		if cryptoEngines.AfterSuite != nil {
			afterSuiteActions = append(afterSuiteActions, cryptoEngines.AfterSuite)
		}
	}

	beforeEach := func() error {
		for _, action := range beforeEachActions {
			err := action()
			if err != nil {
				return err
			}
		}
		return nil
	}

	afterSuite := func() {
		for _, action := range afterSuiteActions {
			if action != nil {
				action()
			}
		}
	}

	return &TestServer{
		EventBus:      eventBus,
		Storage:       storageEngine,
		CryptoEngines: cryptoEngines,
		KMS:           kmsTestServer,
		CA:            caTestServer,
		DeviceManager: func() *DeviceManagerTestServer {
			if servicesMap[DEVICE_MANAGER] != nil {
				return servicesMap[DEVICE_MANAGER].(*DeviceManagerTestServer)
			}
			return nil
		}(),
		DMSManager: func() *DMSManagerTestServer {
			if servicesMap[DMS_MANAGER] != nil {
				return servicesMap[DMS_MANAGER].(*DMSManagerTestServer)
			}
			return nil
		}(),
		VA: func() *VATestServer {
			if servicesMap[VA] != nil {
				return servicesMap[VA].(*VATestServer)
			}
			return nil
		}(),
		Alerts: func() *AlertsTestServer {
			if servicesMap[ALERTS] != nil {
				return servicesMap[ALERTS].(*AlertsTestServer)
			}
			return nil
		}(),
		BeforeEach: beforeEach,
		AfterSuite: afterSuite,
	}, nil
}

func SleepRetry(retry int, sleep time.Duration, f func() error) error {
	var err error
	for range retry {
		err = f()
		if err == nil {
			return nil
		}

		time.Sleep(sleep)
	}

	return fmt.Errorf("could not execute function after %d retries. Last error: %s", retry, err)
}

func getDlqEventBusConfig(conf cconfig.EventBusEngine) cconfig.EventBusEngine {
	dlqEventBus := conf
	if conf.Config != nil {
		dlqEventBus.Config = deepCopy(conf.Config)
		dlqEventBus.Config["exchange"] = "lamassu-dlq"
	}

	return dlqEventBus
}

func deepCopy(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	dst := make(map[string]any, len(src))
	maps.Copy(dst, src)
	return dst
}

func StartWebhookServer() (*gin.Engine, string, func(), error) {
	// Create a custom HTTP handler
	router := gin.Default()

	// Listen on a random free port
	listener, err := net.Listen("tcp", ":0") // :0 to choose a random port
	if err != nil {
		return nil, "", nil, fmt.Errorf("failed to listen on a random port: %w", err)
	}

	addr := listener.Addr().String()
	re := regexp.MustCompile(`:(\d+)$`)
	match := re.FindStringSubmatch(addr)
	var port string
	if len(match) > 1 {
		port = ":" + match[1] // Capture group 1
	}

	url := fmt.Sprintf("http://localhost%s", port)

	// Create an HTTP server
	server := &http.Server{
		Handler: router,
	}

	go func() {
		if err := server.Serve(listener); err != nil {
			log.Printf("Server error: %v", err)
		}
	}()

	shutdown := func() {
		log.Println("Shutting down the server...")
		if err := server.Shutdown(context.Background()); err != nil {
			log.Printf("Server forced to shutdown: %v", err)
		}
	}

	return router, url, shutdown, nil
}
