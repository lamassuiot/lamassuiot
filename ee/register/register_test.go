// SPDX-License-Identifier: LicenseRef-Lamassu-Enterprise

package register_test

import (
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/storage/builder"
	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/dbprovider"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	_ "github.com/lamassuiot/lamassuiot/v4/ee/register"
	"github.com/lamassuiot/lamassuiot/v4/shared/subsystems/pkg/test/subsystems"
	log "github.com/sirupsen/logrus"
)

func TestRegisterAddsOracleStorageEngine(t *testing.T) {
	if storage.GetEngineBuilder(config.Oracle) == nil {
		t.Fatal("the Oracle storage engine is not registered")
	}
	_, err := builder.BuildStorageEngine(log.WithField("test", "oracle"), config.PluggableStorageEngine{Provider: config.Oracle, Config: map[string]any{}})
	if err == nil {
		t.Fatal("the Oracle storage engine accepted a configuration without connection settings")
	}
}

func TestRegisterAddsOracleStorageSubsystem(t *testing.T) {
	if _, ok := subsystems.LookupSubsystemBuilder[subsystems.StorageSubsystem](subsystems.Oracle); !ok {
		t.Fatal("the Oracle storage subsystem is not registered")
	}
}

func TestRegisterAddsOracleAuthzDatabase(t *testing.T) {
	if _, ok := dbprovider.Lookup("oracle"); !ok {
		t.Fatal("the Oracle Authz database provider is not registered")
	}
	if _, ok := dbprovider.ListFiltersFor("oracle"); !ok {
		t.Fatal("the Oracle Authz list filters are not registered")
	}
}
