package postgres

import (
	"fmt"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	lconfig "github.com/lamassuiot/lamassuiot/v4/engines/storage/postgres/config"
	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"
)

func Register() {
	storage.RegisterStorageEngine(config.Postgres, func(logger *log.Entry, conf config.PluggableStorageEngine) (storage.StorageEngine, error) {
		config, err := config.DecodeStruct[lconfig.PostgresPSEConfig](conf.Config)
		if err != nil {
			return nil, fmt.Errorf("could not decode couchdb config: %s", err)
		}
		return NewStorageEngine(logger, config)
	})
}

const (
	MAIN_DB_NAME = "pki"

	CA_SCHEMA           = "ca"
	DEVICE_SCHEMA       = "devicemanager"
	DMS_SCHEMA          = "dmsmanager"
	ALERTS_SCHEMA       = "alerts"
	VA_SCHEMA           = "va"
	KMS_SCHEMA          = "kms"
	CONTROLPLANE_SCHEMA = "controlplane"
)

type PostgresStorageEngine struct {
	storage.CommonStorageEngine
	Config              lconfig.PostgresPSEConfig
	logger              *log.Entry
	controlPlaneDB      *gorm.DB
	controlPlaneTenants storage.ControlPlaneTenantRepo
}

func NewStorageEngine(logger *log.Entry, config lconfig.PostgresPSEConfig) (storage.StorageEngine, error) {
	return &PostgresStorageEngine{
		Config: config,
		logger: logger,
	}, nil
}

func (s *PostgresStorageEngine) GetProvider() config.StorageProvider {
	return config.Postgres
}

func (s *PostgresStorageEngine) GetCAStorage() (storage.CACertificatesRepo, error) {
	if s.CA == nil {
		err := s.initialiceCACertStorage()
		if err != nil {
			return nil, fmt.Errorf("could not initialize postgres CA and Cert clients: %s", err)
		}
	}

	return s.CA, nil
}

func (s *PostgresStorageEngine) initialiceCACertStorage() error {
	psqlCli, err := CreatePostgresDBConnection(s.logger, s.Config, CA_SCHEMA)
	if err != nil {
		return err
	}

	if s.CA == nil {
		s.CA, err = NewCAPostgresRepository(s.logger, psqlCli)
		if err != nil {
			return err
		}
	}

	if s.Cert == nil {
		s.Cert, err = NewCertificateRepository(s.logger, psqlCli)
		if err != nil {
			return err
		}
	}

	if s.IssuanceProfile == nil {
		s.IssuanceProfile, err = NewIssuanceProfileRepository(s.logger, psqlCli)
		if err != nil {
			return err
		}
	}

	return nil
}

func (s *PostgresStorageEngine) GetCertStorage() (storage.CertificatesRepo, error) {
	if s.Cert == nil {
		err := s.initialiceCACertStorage()
		if err != nil {
			return nil, fmt.Errorf("could not initialize postgres CA and Cert clients: %s", err)
		}
	}

	return s.Cert, nil
}

func (s *PostgresStorageEngine) GetIssuanceProfileStorage() (storage.IssuanceProfileRepo, error) {
	if s.IssuanceProfile == nil {
		err := s.initialiceCACertStorage()
		if err != nil {
			return nil, fmt.Errorf("could not intialize Issuance profile: %s", err)
		}
	}

	return s.IssuanceProfile, nil
}

func (s *PostgresStorageEngine) GetDeviceStorage() (storage.DeviceManagerRepo, error) {
	if s.Device == nil {
		psqlCli, err := CreatePostgresDBConnection(s.logger, s.Config, DEVICE_SCHEMA)
		if err != nil {
			return nil, fmt.Errorf("could not create postgres client: %s", err)
		}

		deviceStore, err := NewDeviceManagerRepository(s.logger, psqlCli)
		if err != nil {
			return nil, fmt.Errorf("could not initialize postgres Device client: %s", err)
		}
		s.Device = deviceStore
	}

	return s.Device, nil
}

func (s *PostgresStorageEngine) GetCRLSettingsStorage() (storage.CRLSettingsRepo, error) {
	if s.VA == nil {
		psqlCli, err := CreatePostgresDBConnection(s.logger, s.Config, VA_SCHEMA)
		if err != nil {
			return nil, fmt.Errorf("could not create postgres client: %s", err)
		}

		store, err := NewCRLSettingsRepository(s.logger, psqlCli)
		if err != nil {
			return nil, fmt.Errorf("could not initialize postgres CRL settings client: %s", err)
		}
		s.VA = store
	}

	return s.VA, nil
}

func (s *PostgresStorageEngine) GetDMSStorage() (storage.DMSRepo, error) {
	if s.DMS == nil {
		psqlCli, err := CreatePostgresDBConnection(s.logger, s.Config, DMS_SCHEMA)
		if err != nil {
			return nil, fmt.Errorf("could not create postgres client: %s", err)
		}

		dmsStore, err := NewDMSManagerRepository(s.logger, psqlCli)
		if err != nil {
			return nil, fmt.Errorf("could not initialize postgres DMS client: %s", err)
		}
		s.DMS = dmsStore
	}
	return s.DMS, nil
}

func (s *PostgresStorageEngine) GetEventsStorage() (storage.EventRepository, error) {
	if s.Events == nil {
		s.initialiceSubscriptionsStorage()
	}
	return s.Events, nil
}

func (s *PostgresStorageEngine) GetSubscriptionsStorage() (storage.SubscriptionsRepository, error) {
	if s.Subscriptions == nil {
		s.initialiceSubscriptionsStorage()
	}
	return s.Subscriptions, nil
}

func (s *PostgresStorageEngine) initialiceSubscriptionsStorage() error {
	psqlCli, err := CreatePostgresDBConnection(s.logger, s.Config, ALERTS_SCHEMA)
	if err != nil {
		return err
	}

	if s.Subscriptions == nil {
		s.Subscriptions, err = NewSubscriptionsPostgresRepository(s.logger, psqlCli)
		if err != nil {
			return err
		}
	}

	if s.Events == nil {
		s.Events, err = NewEventsPostgresRepository(s.logger, psqlCli)
		if err != nil {
			return err
		}
	}

	return nil
}

func (s *PostgresStorageEngine) GetKMSStorage() (storage.KMSKeysRepo, error) {
	if s.KMS == nil {
		psqlCli, err := CreatePostgresDBConnection(s.logger, s.Config, KMS_SCHEMA)
		if err != nil {
			return nil, fmt.Errorf("could not create postgres client: %s", err)
		}

		kmsStore, err := NewKMSPostgresRepository(s.logger, psqlCli)
		if err != nil {
			return nil, fmt.Errorf("could not initialize postgres DMS client: %s", err)
		}
		s.KMS = kmsStore
	}
	return s.KMS, nil
}

func (s *PostgresStorageEngine) initializeControlPlaneStorage() error {
	if s.controlPlaneDB == nil {
		db, err := CreatePostgresDBConnection(s.logger, s.Config, CONTROLPLANE_SCHEMA)
		if err != nil {
			return fmt.Errorf("could not create control plane postgres client: %w", err)
		}
		s.controlPlaneDB = db
	}
	if s.controlPlaneTenants == nil {
		tenantStore, err := NewControlPlaneTenantRepository(s.logger, s.controlPlaneDB)
		if err != nil {
			return fmt.Errorf("could not initialize postgres control plane client: %w", err)
		}
		s.controlPlaneTenants = tenantStore
	}
	return nil
}

func (s *PostgresStorageEngine) GetControlPlaneTenantStorage() (storage.ControlPlaneTenantRepo, error) {
	if err := s.initializeControlPlaneStorage(); err != nil {
		return nil, err
	}
	return s.controlPlaneTenants, nil
}
