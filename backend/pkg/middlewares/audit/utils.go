package auditpub

import (
	"context"

	coreaudit "github.com/lamassuiot/lamassuiot/v4/core/pkg/audit"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/eventpub"
)

type AuditBody = coreaudit.AuditBody
type AuditPublisher = coreaudit.AuditPublisher

func NewAuditPublisher(publisher eventpub.ICloudEventPublisher) *AuditPublisher {
	return coreaudit.NewAuditPublisher(publisher)
}

func WithSubject(ctx context.Context, subject string) context.Context {
	return coreaudit.WithSubject(ctx, subject)
}

func SubjectOf(build func(string) string, id string) string {
	return coreaudit.SubjectOf(build, id)
}
