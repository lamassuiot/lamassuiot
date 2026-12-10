//go:build enterprise

package service

// Registers the Oracle Authz database provider and its test database,
// selected with LAMASSU_TEST_STORAGE_PROVIDER=oracle.
import (
	_ "github.com/lamassuiot/lamassuiot/v4/ee/connectors/authz/oracle"
	_ "github.com/lamassuiot/lamassuiot/v4/ee/connectors/authz/oracle/oracletest"
)
