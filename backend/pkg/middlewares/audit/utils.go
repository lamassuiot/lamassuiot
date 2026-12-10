// SPDX-License-Identifier: AGPL-3.0-only

package auditpub

import (
	"context"
	"fmt"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/middlewares/eventpub"
	"github.com/lamassuiot/lamassuiot/v4/core"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
)

type AuditBody struct {
	Input      any      `json:"input"`
	HasError   bool     `json:"has_error"`
	Output     any      `json:"output"`
	Principals []string `json:"principals,omitempty"`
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

	if err != nil {
		auditEventType = fmt.Sprintf("%s.error", eventType)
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
