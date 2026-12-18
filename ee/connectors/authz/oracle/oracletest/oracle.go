// SPDX-License-Identifier: LicenseRef-Lamassu-Enterprise

// Package oracletest runs the Authz integration tests against Oracle. Import
// it for its side effect from the test packages that use testutil, and set
// LAMASSU_TEST_STORAGE_PROVIDER=oracle.
package oracletest

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/testutil"
	oraclestorage "github.com/lamassuiot/lamassuiot/v4/ee/engines/storage/oracle"
	"github.com/lamassuiot/lamassuiot/v4/shared/subsystems/pkg/test/dockerrunner"
	mobycontainer "github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/ory/dockertest/v4"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

const (
	oracleUser     = "AUTHZ_TEST"
	oraclePassword = "OracleTest_123"
	oracleImageTag = "23.26.3-slim-faststart"
)

func init() {
	testutil.RegisterTestDatabase("oracle", testutil.TestDatabase{
		Run:     runOracleWithMigration,
		Cleanup: cleanupOracleTestDatabase,
	})
}

// oracleTestDatabase is the Oracle container shared by the tests of a
// package; each test gets the same connection on an emptied schema.
var oracleTestDatabase struct {
	sync.Mutex
	container *testutil.DatabaseContainer
}

func runOracleWithMigration(migrationPath string) (*testutil.DatabaseContainer, error) {
	oracleTestDatabase.Lock()
	if oracleTestDatabase.container == nil {
		container, err := startOracleTestDatabase()
		if err != nil {
			oracleTestDatabase.Unlock()
			return nil, err
		}
		oracleTestDatabase.container = container
	}
	shared := oracleTestDatabase.container
	oracleTestDatabase.Unlock()

	if err := resetOracleSchema(shared.DB); err != nil {
		return nil, fmt.Errorf("reset Oracle Authz test schema: %w", err)
	}
	if migrationPath != "" {
		if err := applyOracleFixture(shared.DB, migrationPath); err != nil {
			_ = resetOracleSchema(shared.DB)
			return nil, err
		}
	}

	var cleanupOnce sync.Once
	var cleanupErr error
	return testutil.NewDatabaseContainer(shared.DB, func() error {
		cleanupOnce.Do(func() {
			cleanupErr = resetOracleSchema(shared.DB)
		})
		return cleanupErr
	}, false), nil
}

// cleanupOracleTestDatabase closes the package-scoped Oracle container after
// all tests using the shared database have completed.
func cleanupOracleTestDatabase() error {
	oracleTestDatabase.Lock()
	defer oracleTestDatabase.Unlock()
	if oracleTestDatabase.container == nil {
		return nil
	}
	container := oracleTestDatabase.container
	oracleTestDatabase.container = nil
	return container.Cleanup()
}

func startOracleTestDatabase() (*testutil.DatabaseContainer, error) {
	cleanup, resource, pool, err := dockerrunner.RunDocker("gvenzl/oracle-free",
		dockertest.WithTag(oracleImageTag),
		dockertest.WithContainerConfig(func(cfg *mobycontainer.Config) {
			cfg.ExposedPorts = network.PortSet{network.MustParsePort("1521/tcp"): {}}
		}),
		dockertest.WithEnv([]string{
			"ORACLE_PASSWORD=" + oraclePassword,
			"APP_USER=" + oracleUser,
			"APP_USER_PASSWORD=" + oraclePassword,
		}),
		dockertest.WithLabels(map[string]string{"group": "lamassuiot-tests", "engine": "oracle", "service": "authz"}),
		dockertest.WithPortBindings(network.PortMap{
			network.MustParsePort("1521/tcp"): []network.PortBinding{{
				HostIP: netip.MustParseAddr("0.0.0.0"),
			}},
		}),
	)
	if err != nil {
		return nil, fmt.Errorf("start Oracle Authz test database: %w", err)
	}
	container := testutil.NewDatabaseContainer(nil, cleanup, true)
	port, err := dockerrunner.WaitForPublishedPort(context.Background(), pool.Client(), resource.ID(), "1521/tcp")
	if err != nil {
		_ = container.Cleanup()
		return nil, fmt.Errorf("publish Oracle Authz test port: %w", err)
	}
	connectString := fmt.Sprintf("localhost:%s/FREEPDB1", port)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	err = pool.Retry(ctx, 3*time.Minute, func() error {
		pool, err := oraclestorage.OpenDatabaseWithOptions(ctx, oraclestorage.ConnectionOptions{
			ConnectString: connectString,
			Username:      oracleUser,
			Password:      oraclePassword,
			MaxOpenConns:  8,
		})
		if err != nil {
			return err
		}
		db, err := oraclestorage.OpenGORM(pool)
		if err != nil {
			_ = pool.Close()
			return err
		}
		db.Logger = logger.Default.LogMode(logger.Silent)
		container.DB = db
		return nil
	})
	if err != nil {
		_ = container.Cleanup()
		return nil, fmt.Errorf("connect to Oracle Authz test database: %w", err)
	}
	return container, nil
}

func applyOracleFixture(db *gorm.DB, migrationPath string) error {
	content, err := os.ReadFile(migrationPath)
	if err != nil {
		return fmt.Errorf("read Oracle test fixture: %w", err)
	}
	for _, statement := range strings.Split(string(content), ";") {
		statement = strings.TrimSpace(statement)
		if statement == "" {
			continue
		}
		if err := db.Exec(statement).Error; err != nil {
			return fmt.Errorf("apply Oracle test fixture statement %q: %w", statement, err)
		}
	}
	return nil
}

func resetOracleSchema(db *gorm.DB) error {
	const dropTables = `BEGIN
		FOR test_table IN (SELECT table_name FROM user_tables) LOOP
			EXECUTE IMMEDIATE 'DROP TABLE "' || REPLACE(test_table.table_name, '"', '""') || '" CASCADE CONSTRAINTS PURGE';
		END LOOP;
	END;`
	if err := db.Exec(dropTables).Error; err != nil {
		return fmt.Errorf("drop Oracle Authz test tables: %w", err)
	}
	return nil
}
