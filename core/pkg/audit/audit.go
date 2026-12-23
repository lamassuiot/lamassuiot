package audit

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/lamassuiot/lamassuiot/v4/core"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/eventpub"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

type AuditBody struct {
	Input      any      `json:"input"`
	HasError   bool     `json:"has_error"`
	Output     any      `json:"output"`
	Principals []string `json:"principals"`
	// Source is the x-lms-source the caller declared (e.g. "service/va"). It is
	// informative and unverified: internal callers sharing a principal can still
	// be told apart, but it must not be used as an identity.
	Source string `json:"source,omitempty"`
}

type AuditPublisher struct {
	eventpub.ICloudEventPublisher
}

func NewAuditPublisher(publisher eventpub.ICloudEventPublisher) *AuditPublisher {
	return &AuditPublisher{
		ICloudEventPublisher: publisher,
	}
}

func (audit *AuditPublisher) HandleServiceOutputAndPublishAuditRecord(ctx context.Context, eventType models.EventType, input any, err error, output any) {
	var auditBody AuditBody
	var auditEventType = fmt.Sprintf("audit.%s", eventType)

	principals, _ := ctx.Value(core.LamassuContextKeyMatchedPrincipals).([]string)
	filtered := make([]string, 0, len(principals))
	for _, principal := range principals {
		if strings.TrimSpace(principal) != "" {
			filtered = append(filtered, principal)
		}
	}
	principals = filtered
	if len(principals) == 0 {
		authType, _ := ctx.Value(core.LamassuContextKeyAuthType).(string)
		authID, _ := ctx.Value(core.LamassuContextKeyAuthID).(string)
		switch {
		case authType == "job" && strings.TrimSpace(authID) != "":
			principals = []string{"system:job:" + authID}
		case authType == "system" && strings.TrimSpace(authID) != "":
			principals = []string{"system:" + authID}
		default:
			principals = []string{"unknown"}
		}
	}

	source, _ := ctx.Value(core.LamassuContextKeySource).(string)

	if err != nil {
		auditEventType = fmt.Sprintf("audit.%s.error", eventType)
		ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, auditEventType)

		auditBody = AuditBody{
			Input:      input,
			HasError:   true,
			Output:     err.Error(),
			Principals: principals,
			Source:     source,
		}
	} else {
		ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, auditEventType)
		auditBody = AuditBody{
			Input:      input,
			HasError:   false,
			Output:     output,
			Principals: principals,
			Source:     source,
		}
	}

	recordOnSpan(ctx, auditEventType, principals, err != nil)
	audit.PublishCloudEvent(ctx, auditBody)
}

// WithSubject names the resource an audit record is about, replacing the
// subject of any enclosing operation: a binding made during an enrollment is
// about the device, not the DMS. An empty subject, for an operation whose
// resource is unknown such as a creation that failed, records none.
func WithSubject(ctx context.Context, subject string) context.Context {
	return context.WithValue(ctx, core.LamassuContextKeyEventSubject, subject)
}

// SubjectOf builds the subject of the resource identified by id, or none when
// the id is unknown.
func SubjectOf(build func(string) string, id string) string {
	if id == "" {
		return ""
	}
	return build(id)
}

// recordOnSpan summarizes an audit record on the span of the audited operation,
// so a trace leads to its audit record as the record's trace ID leads to the
// trace. The input and output stay out of the trace: they may hold credentials,
// and traces are sampled, kept for a short time and readable by more people.
func recordOnSpan(ctx context.Context, eventType string, principals []string, hasError bool) {
	span := trace.SpanFromContext(ctx)
	if !span.IsRecording() {
		return
	}
	attrs := []attribute.KeyValue{
		attribute.String("lamassu.audit.type", eventType),
		attribute.StringSlice("lamassu.audit.principals", principals),
		attribute.Bool("lamassu.audit.has_error", hasError),
	}
	if subject, _ := ctx.Value(core.LamassuContextKeyEventSubject).(string); subject != "" {
		attrs = append(attrs, attribute.String("lamassu.audit.subject", subject))
		addSpanSubject(span, subject)
	}
	span.AddEvent("audit", trace.WithAttributes(attrs...))
}

const spanSubjectsKey = attribute.Key("lamassu.audit.subjects")

// addSpanSubject adds subject to the resources the span's audit records are
// about, kept as a span attribute so that traces can be searched by resource.
// A span may produce several records, such as an enrollment and the binding it
// makes, so the attribute lists them all, each once. The subjects already
// listed are read back from the span, which the SDK span allows; any other span
// only gets the latest one.
func addSpanSubject(span trace.Span, subject string) {
	var subjects []string
	if readable, ok := span.(interface{ Attributes() []attribute.KeyValue }); ok {
		for _, kv := range readable.Attributes() {
			if kv.Key == spanSubjectsKey {
				subjects = kv.Value.AsStringSlice()
			}
		}
	}
	if slices.Contains(subjects, subject) {
		return
	}
	span.SetAttributes(spanSubjectsKey.StringSlice(append(subjects, subject)))
}
