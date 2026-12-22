package auditpub

import (
	"context"
	"errors"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core"
	coreaudit "github.com/lamassuiot/lamassuiot/v4/core/pkg/audit"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

// auditSpanEvent publishes an audit record within a span and returns the
// attributes of the "audit" event recorded on it.
func auditSpanEvent(t *testing.T, ctx context.Context, err error) map[attribute.Key]attribute.Value {
	t.Helper()
	recorder := tracetest.NewSpanRecorder()
	tracer := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder)).Tracer("test")
	ctx, span := tracer.Start(ctx, "CreateDMS")

	const secret = "webhook-secret"
	coreaudit.NewAuditPublisher(&captureAudit{}).HandleServiceOutputAndPublishAuditRecord(ctx, models.EventCreateDMSKey, map[string]string{"key": secret}, err, map[string]string{"key": secret})
	span.End()

	spans := recorder.Ended()
	require.Len(t, spans, 1)
	var attrs map[attribute.Key]attribute.Value
	for _, event := range spans[0].Events() {
		if event.Name != "audit" {
			continue
		}
		require.Nil(t, attrs, "more than one audit event on the span")
		attrs = map[attribute.Key]attribute.Value{}
		for _, kv := range event.Attributes {
			attrs[kv.Key] = kv.Value
			require.NotContains(t, kv.Value.String(), secret, "the audit input and output must not reach the trace")
		}
	}
	require.NotNil(t, attrs, "no audit event on the span")
	return attrs
}

// The span of an audited operation names the audit record it produced, so a
// trace leads to its audit record as the record's trace ID leads to the trace.
func TestAuditRecordIsSummarizedOnTheSpan(t *testing.T) {
	ctx := context.WithValue(context.Background(), core.LamassuContextKeyMatchedPrincipals, []string{"x509:boot-01/1a2b", "webhook:corp-auth"})
	ctx = coreaudit.WithSubject(ctx, models.DMSSubject("dms-1"))

	attrs := auditSpanEvent(t, ctx, nil)

	require.Equal(t, "audit.dms.create", attrs["lamassu.audit.type"].AsString())
	require.Equal(t, "dms/dms-1", attrs["lamassu.audit.subject"].AsString())
	require.Equal(t, []string{"x509:boot-01/1a2b", "webhook:corp-auth"}, attrs["lamassu.audit.principals"].AsStringSlice())
	require.False(t, attrs["lamassu.audit.has_error"].AsBool())
}

func TestFailedAuditRecordIsSummarizedOnTheSpan(t *testing.T) {
	attrs := auditSpanEvent(t, context.Background(), errors.New("failed"))

	require.Equal(t, "audit.dms.create.error", attrs["lamassu.audit.type"].AsString())
	require.Equal(t, []string{"unknown"}, attrs["lamassu.audit.principals"].AsStringSlice())
	require.True(t, attrs["lamassu.audit.has_error"].AsBool())
	_, hasSubject := attrs["lamassu.audit.subject"]
	require.False(t, hasSubject, "a record without subject sets none on the span")
}

// The span lists the resources of every audit record it produced, so traces can
// be searched by resource: an enrollment records both the binding of the device
// and the enrollment in the DMS.
func TestSpanListsTheSubjectsOfItsAuditRecords(t *testing.T) {
	recorder := tracetest.NewSpanRecorder()
	tracer := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder)).Tracer("test")
	ctx, span := tracer.Start(context.Background(), "Enroll")
	pub := coreaudit.NewAuditPublisher(&captureAudit{})

	pub.HandleServiceOutputAndPublishAuditRecord(coreaudit.WithSubject(ctx, "device/device-1"), models.EventBindDeviceIdentityKey, nil, nil, nil)
	pub.HandleServiceOutputAndPublishAuditRecord(coreaudit.WithSubject(ctx, "dms/dms-1"), models.EventEnrollKey, nil, nil, nil)
	pub.HandleServiceOutputAndPublishAuditRecord(coreaudit.WithSubject(ctx, "dms/dms-1"), models.EventEnrollKey, nil, nil, nil)
	pub.HandleServiceOutputAndPublishAuditRecord(coreaudit.WithSubject(ctx, ""), models.EventCreateCAKey, nil, errors.New("failed"), nil)
	span.End()

	var subjects []string
	for _, kv := range recorder.Ended()[0].Attributes() {
		if kv.Key == "lamassu.audit.subjects" {
			subjects = kv.Value.AsStringSlice()
		}
	}
	require.Equal(t, []string{"device/device-1", "dms/dms-1"}, subjects)
}
