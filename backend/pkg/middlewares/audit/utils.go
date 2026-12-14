package auditpub

import (
	"context"
	"fmt"
	"strings"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/middlewares/eventpub"
	"github.com/lamassuiot/lamassuiot/v4/core"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
)

type AuditBody struct {
	Input      any      `json:"input"`
	HasError   bool     `json:"has_error"`
	Output     any      `json:"output"`
	Principals []string `json:"principals"`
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

	if err != nil {
		auditEventType = fmt.Sprintf("audit.%s.error", eventType)
		ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, auditEventType)

		auditBody = AuditBody{
			Input:      input,
			HasError:   true,
			Output:     err.Error(),
			Principals: principals,
		}
	} else {
		ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, auditEventType)
		auditBody = AuditBody{
			Input:      input,
			HasError:   false,
			Output:     output,
			Principals: principals,
		}
	}

	audit.PublishCloudEvent(ctx, auditBody)
}

// WithSubject names the resource an audit record is about, replacing the
// subject of any enclosing operation: a binding made during an enrollment is
// about the device, not the DMS. An empty subject, for an operation whose
// resource is unknown such as a creation that failed, records none.
func WithSubject(ctx context.Context, subject string) context.Context {
	return context.WithValue(ctx, core.LamassuContextKeyEventSubject, subject)
}

// subjectOf builds the subject of the resource identified by id, or none when
// the id is unknown.
func subjectOf(build func(string) string, id string) string {
	if id == "" {
		return ""
	}
	return build(id)
}
