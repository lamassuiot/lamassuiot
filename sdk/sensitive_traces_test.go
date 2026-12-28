package sdk

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestSensitiveTraceExport(t *testing.T) {
	sink := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(diagnosticExporter{sink}))
	defer tp.Shutdown(context.Background())
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("sig") != "hidden-query" {
			t.Error("missing original query")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer s.Close()
	client := &http.Client{Transport: otelhttp.NewTransport(nil, otelhttp.WithTracerProvider(tp))}
	resp, err := client.Get(s.URL + "/hidden-path?sig=hidden-query")
	require.NoError(t, err)
	_, err = io.Copy(io.Discard, resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	_, span := tp.Tracer("gorm.io/plugin/opentelemetry").Start(context.Background(), "UPDATE dmss")
	span.SetAttributes(attribute.String("db.query.text", "UPDATE dmss SET settings=$1"))
	span.RecordError(errors.New("invalid data hidden-key"))
	span.SetStatus(codes.Error, "invalid data hidden-key")
	span.End()
	got := sink.GetSpans()
	require.Len(t, got, 2)
	require.NotContains(t, fmt.Sprint(got), "hidden-")
	require.Contains(t, fmt.Sprint(got), "UPDATE dmss SET settings=$1")
	require.Equal(t, codes.Error, got[1].Status.Code)
}
