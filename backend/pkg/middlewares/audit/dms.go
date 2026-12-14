package auditpub

import (
	"context"
	"crypto/x509"

	bhelpers "github.com/lamassuiot/lamassuiot/v4/backend/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/middlewares/eventpub"
	lservices "github.com/lamassuiot/lamassuiot/v4/backend/pkg/services"
	"github.com/lamassuiot/lamassuiot/v4/core"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
)

type DmsAuditEventPublisher struct {
	next     services.DMSManagerService
	auditPub AuditPublisher
}

func NewDmsAuditEventPublisher(audit AuditPublisher) lservices.DMSManagerMiddleware {
	return func(next services.DMSManagerService) services.DMSManagerService {
		return &DmsAuditEventPublisher{
			next: next,
			auditPub: AuditPublisher{
				ICloudEventPublisher: eventpub.NewEventPublisherWithSourceMiddleware(audit, models.DMSManagerSource),
			},
		}
	}
}

func (mw DmsAuditEventPublisher) GetDMSStats(ctx context.Context, input services.GetDMSStatsInput) (*models.DMSStats, error) {
	return mw.next.GetDMSStats(ctx, input)
}

func (mw DmsAuditEventPublisher) CreateDMS(ctx context.Context, input services.CreateDMSInput) (output *models.DMS, err error) {
	defer func() {
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, models.EventCreateDMSKey, map[string]any{"id": input.ID, "name": input.Name}, err, dmsAuditSummary(output))
	}()

	return mw.next.CreateDMS(ctx, input)
}

func (mw DmsAuditEventPublisher) UpdateDMS(ctx context.Context, input services.UpdateDMSInput) (output *models.DMS, err error) {
	defer func() {
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, models.EventUpdateDMSKey, map[string]any{"id": input.ID, "name": input.Name}, err, dmsAuditSummary(output))
	}()

	return mw.next.UpdateDMS(ctx, input)
}

func (mw DmsAuditEventPublisher) GetDMSByID(ctx context.Context, input services.GetDMSByIDInput) (*models.DMS, error) {
	return mw.next.GetDMSByID(ctx, input)
}

func (mw DmsAuditEventPublisher) GetAll(ctx context.Context, input services.GetAllInput) (string, error) {
	return mw.next.GetAll(ctx, input)
}

func (mw DmsAuditEventPublisher) CACerts(ctx context.Context, aps string) ([]*x509.Certificate, error) {
	return mw.next.CACerts(ctx, aps)
}

func (mw DmsAuditEventPublisher) Enroll(ctx context.Context, csr *x509.CertificateRequest, aps string) (out *x509.Certificate, err error) {
	ctx, authenticated := helpers.WithAuthenticatedPrincipalSlot(ctx)
	defer func() {
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(withESTPrincipal(ctx, authenticated()), models.EventEnrollKey, map[string]any{
			"csr": csr,
			"aps": aps,
		}, err, (*models.X509Certificate)(out))
	}()

	return mw.next.Enroll(ctx, csr, aps)
}

func (mw DmsAuditEventPublisher) Reenroll(ctx context.Context, csr *x509.CertificateRequest, aps string) (out *x509.Certificate, err error) {
	ctx, authenticated := helpers.WithAuthenticatedPrincipalSlot(ctx)
	//TODO: check if this is correct
	defer func() {
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(withESTPrincipal(ctx, authenticated()), models.EventReEnrollKey, map[string]any{
			"csr": csr,
			"aps": aps,
		}, err, (*models.X509Certificate)(out))
	}()

	return mw.next.Reenroll(ctx, csr, aps)
}

func (mw DmsAuditEventPublisher) ServerKeyGen(ctx context.Context, csr *x509.CertificateRequest, aps string) (cert *x509.Certificate, key any, err error) {
	ctx, authenticated := helpers.WithAuthenticatedPrincipalSlot(ctx)
	defer func() {
		// The generated private key must never be included in the audit record.
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(withESTPrincipal(ctx, authenticated()), models.EventServerKeyGenKey, map[string]any{"dms": aps}, err, cert)
	}()
	return mw.next.ServerKeyGen(ctx, csr, aps)
}

func (mw DmsAuditEventPublisher) BindIdentityToDevice(ctx context.Context, input services.BindIdentityToDeviceInput) (output *models.BindIdentityToDeviceOutput, err error) {
	defer func() {
		// Inside an EST operation, the binding is attributed to the principal
		// that operation authenticated; otherwise Authz already set it.
		auditCtx := ctx
		if principal := helpers.AuthenticatedPrincipal(ctx); principal != "" {
			auditCtx = withESTPrincipal(ctx, principal)
		}
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(auditCtx, models.EventBindDeviceIdentityKey, input, err, nil)
	}()

	return mw.next.BindIdentityToDevice(ctx, input)
}

func (mw DmsAuditEventPublisher) UpdateDMSMetadata(ctx context.Context, input services.UpdateDMSMetadataInput) (output *models.DMS, err error) {
	defer func() {
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, models.EventUpdateDMSMetadataKey, map[string]any{"id": input.ID}, err, dmsAuditSummary(output))
	}()

	return mw.next.UpdateDMSMetadata(ctx, input)
}

// withESTPrincipal attributes an EST operation, which bypasses Authz, to the
// principal the DMS authenticated. When authentication did not succeed, the
// client certificate the device presented is recorded as unverified.
func withESTPrincipal(ctx context.Context, principal string) context.Context {
	if principal == "" {
		cert, ok := ctx.Value(core.LamassuContextKeyAuthCredentialStruct).(*x509.Certificate)
		if !ok || cert == nil {
			return ctx
		}
		principal = "x509-unverified:" + bhelpers.CertificateIdentity(cert)
	}
	return context.WithValue(ctx, core.LamassuContextKeyMatchedPrincipals, []string{principal})
}

// Settings and metadata may contain webhook credentials, so audit records use
// an allowlisted summary rather than serializing the returned DMS.
func dmsAuditSummary(dms *models.DMS) any {
	if dms == nil {
		return nil
	}
	return map[string]any{"id": dms.ID, "name": dms.Name}
}

func (mw DmsAuditEventPublisher) DeleteDMS(ctx context.Context, input services.DeleteDMSInput) (err error) {
	defer func() {
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, models.EventDeleteDMSKey, input, err, nil)
	}()

	return mw.next.DeleteDMS(ctx, input)
}
