package auditpub

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/middlewares/eventpub"
	"github.com/lamassuiot/lamassuiot/v4/core"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/sirupsen/logrus"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// AuditBody is the data of an audit record. Every record of an action has the
// same event type; the outcome tells a success from a failure.
type AuditBody struct {
	Principals []string    `json:"principals"`
	Action     string      `json:"action"`
	Outcome    string      `json:"outcome"`
	Error      *AuditError `json:"error,omitempty"`
	// Request and Result are the input and output of the operation, without the
	// fields tagged `audit:"redact"`. Result is absent on failure.
	Request any `json:"request,omitempty"`
	Result  any `json:"result,omitempty"`
	// Redacted is RedactionFailed when the credentials could not be removed:
	// Request and Result are then left out.
	Redacted string `json:"redacted,omitempty"`
}

// AuditError is why an operation failed: a code from errs.Code and the error
// text.
type AuditError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

const (
	OutcomeSuccess  = "success"
	OutcomeFailure  = "failure"
	RedactionFailed = "failed"
)

type AuditPublisher struct {
	eventpub.ICloudEventPublisher
}

func NewAuditPublisher(publisher eventpub.ICloudEventPublisher) *AuditPublisher {
	return &AuditPublisher{
		ICloudEventPublisher: publisher,
	}
}

func (audit *AuditPublisher) HandleServiceOutputAndPublishAuditRecord(ctx context.Context, eventType models.EventType, input any, err error, output any) {
	auditEventType := fmt.Sprintf("audit.%s", eventType)
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, auditEventType)

	principals := auditPrincipals(ctx)
	body := AuditBody{
		Principals: principals,
		Action:     string(eventType),
		Outcome:    OutcomeSuccess,
	}
	if err != nil {
		body.Outcome = OutcomeFailure
		body.Error = &AuditError{Code: errs.Code(err), Message: err.Error()}
		output = nil
	}

	request, redactErr := helpers.RedactForAudit(input)
	var result any
	if redactErr == nil {
		result, redactErr = helpers.RedactForAudit(output)
	}
	if redactErr != nil {
		logrus.WithField("audit", auditEventType).Errorf("could not remove the credentials of the audit record, publishing it without request and result: %s", redactErr)
		body.Redacted = RedactionFailed
	} else {
		body.Request, body.Result = request, result
	}

	recordOnSpan(ctx, auditEventType, principals, err != nil)
	audit.PublishCloudEvent(ctx, body)
}

// auditPrincipals returns who performed the operation, never empty.
func auditPrincipals(ctx context.Context) []string {
	principals, _ := ctx.Value(core.LamassuContextKeyMatchedPrincipals).([]string)
	filtered := make([]string, 0, len(principals))
	for _, principal := range principals {
		if strings.TrimSpace(principal) != "" {
			filtered = append(filtered, principal)
		}
	}
	if len(filtered) > 0 {
		return filtered
	}
	authType, _ := ctx.Value(core.LamassuContextKeyAuthType).(string)
	authID, _ := ctx.Value(core.LamassuContextKeyAuthID).(string)
	switch {
	case authType == "job" && strings.TrimSpace(authID) != "":
		return []string{"system:job:" + authID}
	case authType == "system" && strings.TrimSpace(authID) != "":
		return []string{"system:" + authID}
	}
	return []string{"unknown"}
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
