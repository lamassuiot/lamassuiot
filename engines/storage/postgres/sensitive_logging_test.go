package postgres

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/plugin/opentelemetry/tracing"
)

func TestSensitiveSQLLogs(t *testing.T) {
	var buf bytes.Buffer
	l := logrus.New()
	l.SetOutput(&buf)
	l.SetLevel(logrus.TraceLevel)
	logger := NewGormLogger(logrus.NewEntry(l))
	db, err := gorm.Open(postgres.Open("host=localhost dbname=test"), &gorm.Config{DryRun: true, SkipDefaultTransaction: true, DisableAutomaticPing: true, Logger: logger})
	require.NoError(t, err)
	sink := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(sink))
	defer tp.Shutdown(context.Background())
	require.NoError(t, db.Use(newSQLTracingPlugin(tracing.WithTracerProvider(tp), tracing.WithoutMetrics())))

	const testAPIKey, testOIDCSecret, testKeyContent = "hidden-api-key", "hidden-oidc-secret", "hidden-key-content"
	var settings models.DMSSettings
	client := &settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsExternalWebhook.Config.HTTPClient
	client.AuthApiKeyOptions.Key = testAPIKey
	client.AuthJWTOptions.ClientSecret = testOIDCSecret
	client.AuthMTLSOptions.KeyContent = testKeyContent
	result := db.Create(&models.DMS{ID: "test", Settings: settings})
	require.NoError(t, result.Error)
	boundSQL := db.Dialector.Explain(result.Statement.SQL.String(), result.Statement.Vars...)
	spans := sink.GetSpans()
	require.Len(t, spans, 1)
	attrs := fmt.Sprint(spans[0].Attributes)
	require.Contains(t, spans[0].Attributes, attribute.String("db.query.text", result.Statement.SQL.String()))
	require.Contains(t, buf.String(), "INSERT")
	for _, s := range []string{testAPIKey, testOIDCSecret, testKeyContent} {
		require.Contains(t, boundSQL, s)
		require.NotContains(t, buf.String(), s)
		require.NotContains(t, attrs, s)
	}
	require.Contains(t, buf.String(), "$1")
	logger.Trace(context.Background(), time.Now(), func() (string, int64) { return "UPDATE dms SET settings=$1", 0 }, errors.New("invalid data "+testKeyContent))
	require.NotContains(t, buf.String(), testKeyContent)
}
