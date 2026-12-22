package auditpub

import (
	"context"
	"crypto/x509"

	beService "github.com/lamassuiot/lamassuiot/v4/backend/pkg/services"
	coreaudit "github.com/lamassuiot/lamassuiot/v4/core/pkg/audit"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/eventpub"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
)

type CRLAuditEventPublisher struct {
	next     services.CRLService
	auditPub coreaudit.AuditPublisher
}

func NewCRLAuditEventPublisher(audit coreaudit.AuditPublisher) beService.CRLMiddleware {
	return func(next services.CRLService) services.CRLService {
		return &CRLAuditEventPublisher{
			next: next,
			auditPub: coreaudit.AuditPublisher{
				ICloudEventPublisher: eventpub.NewEventPublisherWithSourceMiddleware(audit, models.VASource),
			},
		}
	}
}

func (mw *CRLAuditEventPublisher) GetCRL(ctx context.Context, input services.GetCRLInput) (output *x509.RevocationList, err error) {
	return mw.next.GetCRL(ctx, input)
}

func (mw *CRLAuditEventPublisher) GetCRLSettings(ctx context.Context, input services.GetCRLSettingsInput) (output *models.CRLSettings, err error) {
	return mw.next.GetCRLSettings(ctx, input)
}

func (mw *CRLAuditEventPublisher) GetCRLSettingsList(ctx context.Context, input services.GetCRLSettingsListInput) (string, error) {
	return mw.next.GetCRLSettingsList(ctx, input)
}

func (mw *CRLAuditEventPublisher) UpdateCRLSettings(ctx context.Context, input services.UpdateCRLSettingsInput) (output *models.CRLSettings, err error) {
	defer func() {
		ctx := coreaudit.WithSubject(ctx, coreaudit.SubjectOf(models.CRLSubject, input.CAID))
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, models.EventUpdateCRLSettings, input, err, output)
	}()

	return mw.next.UpdateCRLSettings(ctx, input)
}

func (mw *CRLAuditEventPublisher) CalculateCRL(ctx context.Context, input services.CalculateCRLInput) (output *x509.RevocationList, err error) {
	defer func() {
		ctx := coreaudit.WithSubject(ctx, coreaudit.SubjectOf(models.CRLSubject, input.CAID))
		// A failed issuance returns no CRL: it is audited all the same, without
		// a summary.
		var summary any
		if crl := output; crl != nil {
			s := map[string]any{
				"entries":     len(crl.RevokedCertificateEntries),
				"this_update": crl.ThisUpdate,
				"next_update": crl.NextUpdate,
			}
			// The CRL number may be up to 20 octets long, so it is kept as a string.
			if crl.Number != nil {
				s["crl_number"] = crl.Number.String()
			}
			summary = s
		}

		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, models.EventCreateCRL, input, err, summary)
	}()

	return mw.next.CalculateCRL(ctx, input)
}

func (mw *CRLAuditEventPublisher) InitCRLSettings(ctx context.Context, caID string) (output *models.CRLSettings, err error) {
	defer func() {
		ctx := coreaudit.WithSubject(ctx, coreaudit.SubjectOf(models.CRLSubject, caID))
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, models.EventInitCRLSettings, caID, err, output)
	}()

	return mw.next.InitCRLSettings(ctx, caID)
}

func (mw *CRLAuditEventPublisher) FinalizeCRLSettings(ctx context.Context, input services.FinalizeCRLSettingsInput) (output *models.CRLSettings, finalCRL *x509.RevocationList, err error) {
	defer func() {
		ctx := coreaudit.WithSubject(ctx, coreaudit.SubjectOf(models.CRLSubject, input.CAID))
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, models.EventFinalizeCRLSettings, input, err, output)
	}()

	return mw.next.FinalizeCRLSettings(ctx, input)
}

func (mw *CRLAuditEventPublisher) ArchiveCRLSettings(ctx context.Context, input services.ArchiveCRLSettingsInput) (output *models.CRLSettings, err error) {
	defer func() {
		ctx := coreaudit.WithSubject(ctx, coreaudit.SubjectOf(models.CRLSubject, input.CAID))
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, models.EventArchiveCRLSettings, input, err, output)
	}()

	return mw.next.ArchiveCRLSettings(ctx, input)
}

func (mw *CRLAuditEventPublisher) DeleteCRLSettings(ctx context.Context, input services.DeleteCRLSettingsInput) (err error) {
	defer func() {
		ctx := coreaudit.WithSubject(ctx, coreaudit.SubjectOf(models.CRLSubject, input.CAID))
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, models.EventDeleteCRLSettings, input, err, nil)
	}()

	return mw.next.DeleteCRLSettings(ctx, input)
}

// ReconcileCRLSettings records nothing of its own: the changes it makes go through FinalizeCRLSettings and
// ArchiveCRLSettings, which are audited.
func (mw *CRLAuditEventPublisher) ReconcileCRLSettings(ctx context.Context, input services.ReconcileCRLSettingsInput) (*models.CRLSettings, error) {
	return mw.next.ReconcileCRLSettings(ctx, input)
}
