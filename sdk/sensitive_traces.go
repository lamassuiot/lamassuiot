package sdk

import (
	"context"
	"slices"

	"go.opentelemetry.io/contrib/instrumentation/github.com/gin-gonic/gin/otelgin"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

// HTTP instrumentation records request URLs independently of the logger.
// Database and HTTP errors can echo the original data even when the query
// is parameterized. Filter the exported view without mutating shared spans.
type diagnosticExporter struct{ sdktrace.SpanExporter }

func (e diagnosticExporter) ExportSpans(ctx context.Context, spans []sdktrace.ReadOnlySpan) error {
	safe := slices.Clone(spans)
	for i, span := range spans {
		switch span.InstrumentationScope().Name {
		case otelhttp.ScopeName, otelgin.ScopeName, "gorm.io/plugin/opentelemetry":
			safe[i] = diagnosticSpan{span}
		}
	}
	return e.SpanExporter.ExportSpans(ctx, safe)
}

type diagnosticSpan struct{ sdktrace.ReadOnlySpan }

func (s diagnosticSpan) Attributes() []attribute.KeyValue {
	return slices.DeleteFunc(slices.Clone(s.ReadOnlySpan.Attributes()), func(a attribute.KeyValue) bool {
		switch a.Key {
		case "url.full", "url.path", "url.query", "user_agent.original", "http.url", "http.target", "http.user_agent":
			return true
		}
		return false
	})
}

func (s diagnosticSpan) Status() sdktrace.Status {
	return sdktrace.Status{Code: s.ReadOnlySpan.Status().Code}
}

func (s diagnosticSpan) Events() []sdktrace.Event {
	events := slices.Clone(s.ReadOnlySpan.Events())
	for i, event := range events {
		if event.Name == "exception" {
			events[i].Attributes = slices.DeleteFunc(slices.Clone(event.Attributes), func(a attribute.KeyValue) bool {
				return a.Key == "exception.message"
			})
		}
	}
	return events
}
