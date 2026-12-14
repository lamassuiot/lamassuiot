package sdk

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

// Audit records of different services are correlated by trace ID, so the
// service-to-service client must forward the caller's trace context.
func TestServiceClientPropagatesTraceContext(t *testing.T) {
	_, err := InitOtelSDK(context.Background(), "trace-propagation-test", config.OTELConfig{}, models.APIServiceInfo{})
	require.NoError(t, err)

	received := make(chan http.Header, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received <- r.Header.Clone()
	}))
	defer server.Close()

	cli, err := BuildHTTPClient(config.HTTPClient{AuthMode: config.NoAuth}, logrus.NewEntry(logrus.New()))
	require.NoError(t, err)
	cli = HttpClientWithCustomHeaders(HttpClientWithSourceHeaderInjector(cli, "service/test"), "X-Principal-ID", "admin-mode")

	ctx, span := otel.Tracer("test").Start(context.Background(), "caller")
	defer span.End()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	resp, err := cli.Do(req)
	require.NoError(t, err)
	resp.Body.Close()

	remote := otel.GetTextMapPropagator().Extract(context.Background(), propagation.HeaderCarrier(<-received))
	require.True(t, span.SpanContext().TraceID().IsValid())
	require.Equal(t, span.SpanContext().TraceID(), traceIDOf(remote))
}

func traceIDOf(ctx context.Context) trace.TraceID {
	return trace.SpanContextFromContext(ctx).TraceID()
}
