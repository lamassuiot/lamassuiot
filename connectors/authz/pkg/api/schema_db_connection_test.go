package api

import (
	"strings"
	"testing"

	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/sirupsen/logrus"
)

func TestCreateSchemaDBConnectionRejectsUnknownProvider(t *testing.T) {
	_, err := CreateSchemaDBConnection(logrus.NewEntry(logrus.New()), cconfig.PluggableStorageEngine{
		Provider: cconfig.StorageProvider("mysql"),
	})
	if err == nil || !strings.Contains(err.Error(), "unsupported Authz schema database provider") {
		t.Fatalf("unknown provider error = %v", err)
	}
}

func TestCreateSchemaDBConnectionDefaultsToPostgres(t *testing.T) {
	_, err := CreateSchemaDBConnection(logrus.NewEntry(logrus.New()), cconfig.PluggableStorageEngine{
		Config: map[string]any{},
	})
	if err == nil || !strings.Contains(err.Error(), "postgres config is missing required field 'database'") {
		t.Fatalf("default provider error = %v, want Postgres config validation", err)
	}
}
