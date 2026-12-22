package api

import (
	"bytes"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func TestSensitiveSQLLogs(t *testing.T) {
	var buf bytes.Buffer
	l := logrus.New()
	l.SetOutput(&buf)
	l.SetLevel(logrus.TraceLevel)
	db, err := gorm.Open(postgres.Open("host=localhost dbname=test"), &gorm.Config{DryRun: true, DisableAutomaticPing: true, Logger: NewGormLogger(logrus.NewEntry(l))})
	require.NoError(t, err)
	result := db.Exec("SELECT ?", "hidden-authz")
	require.NoError(t, result.Error)
	require.NotContains(t, buf.String(), "hidden-authz")
	require.Contains(t, buf.String(), "SELECT $1")
}
