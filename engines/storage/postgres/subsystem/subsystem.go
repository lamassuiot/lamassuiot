// SPDX-License-Identifier: AGPL-3.0-only

package subsystem

import (
	"fmt"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/engines/storage/postgres"
	postgres_test "github.com/lamassuiot/lamassuiot/v4/engines/storage/postgres/test"
	"github.com/lamassuiot/lamassuiot/v4/shared/subsystems/pkg/test/subsystems"
)

func Register() {
	subsystems.RegisterSubsystemBuilder(subsystems.Postgres, &PostgresSubsystem{})
}

type PostgresSubsystem struct {
	schemas []string
}

func (p *PostgresSubsystem) Prepare(schemas []string) error {
	p.schemas = schemas
	return nil
}

func (p *PostgresSubsystem) Run(exposeAsStandardPort bool) (*subsystems.SubsystemBackend, error) {
	pConfig, postgresEngine := postgres_test.BeforeSuite(p.schemas, exposeAsStandardPort)
	configMap, err := config.EncodeStruct(pConfig)
	if err != nil {
		return nil, fmt.Errorf("could not encode postgres config: %s", err)
	}

	config := config.PluggableStorageEngine{LogLevel: config.Info, Provider: config.Postgres, Config: configMap}
	logger := helpers.SetupLogger(config.LogLevel, "storage", "postgres")

	for _, schemaName := range postgres.OrderForMigration(p.schemas) {
		m := postgres.NewMigrator(logger, postgresEngine.DB[schemaName])
		if m != nil {
			m.MigrateToLatest()
		}
	}

	beforeEach := func() error {
		for _, schemaName := range p.schemas {
			postgresEngine.BeforeEach()
			switch schemaName {
			case "ca":
				_, err := postgres.NewCAPostgresRepository(logger, postgresEngine.DB[schemaName])
				if err != nil {
					return fmt.Errorf("could not run reinitialize CA tables: %s", err)
				}

				_, err = postgres.NewCertificateRepository(logger, postgresEngine.DB[schemaName])
				if err != nil {
					return fmt.Errorf("could not run reinitialize Certificates tables: %s", err)
				}

			case "devicemanager":
				_, err := postgres.NewDeviceManagerRepository(logger, postgresEngine.DB[schemaName])
				if err != nil {
					return fmt.Errorf("could not run reinitialize DeviceManager tables: %s", err)
				}
			case "dmsmanager":
				_, err := postgres.NewDMSManagerRepository(logger, postgresEngine.DB[schemaName])
				if err != nil {
					return fmt.Errorf("could not run reinitialize DMSManager tables: %s", err)
				}
			case "va":
				_, err := postgres.NewCRLSettingsRepository(logger, postgresEngine.DB[schemaName])
				if err != nil {
					return fmt.Errorf("could not run reinitialize VA tables: %s", err)
				}
			case "kms":
				_, err := postgres.NewKMSPostgresRepository(logger, postgresEngine.DB[schemaName])
				if err != nil {
					return fmt.Errorf("could not run reinitialize KMS tables: %s", err)
				}
			case "alerts":
				_, err := postgres.NewSubscriptionsPostgresRepository(logger, postgresEngine.DB[schemaName])
				if err != nil {
					return fmt.Errorf("could not run reinitialize Subscriptions tables: %s", err)
				}

				_, err = postgres.NewEventsPostgresRepository(logger, postgresEngine.DB[schemaName])
				if err != nil {
					return fmt.Errorf("could not run reinitialize Events tables: %s", err)
				}
			default:
				return fmt.Errorf("unknown schema name: %s", schemaName)
			}
		}
		return nil
	}

	return &subsystems.SubsystemBackend{
		Config:     config,
		BeforeEach: beforeEach,
		AfterSuite: postgresEngine.AfterSuite,
	}, nil

}
