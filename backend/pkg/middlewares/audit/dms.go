package auditpub

import (
	"context"
	"crypto/x509"

	bhelpers "github.com/lamassuiot/lamassuiot/v4/backend/pkg/helpers"
	lservices "github.com/lamassuiot/lamassuiot/v4/backend/pkg/services"
	"github.com/lamassuiot/lamassuiot/v4/core"
	coreaudit "github.com/lamassuiot/lamassuiot/v4/core/pkg/audit"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/eventpub"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
)

type DmsAuditEventPublisher struct {
	next     services.DMSManagerService
	auditPub coreaudit.AuditPublisher
}

func NewDmsAuditEventPublisher(audit coreaudit.AuditPublisher) lservices.DMSManagerMiddleware {
	return func(next services.DMSManagerService) services.DMSManagerService {
		return &DmsAuditEventPublisher{
			next: next,
			auditPub: coreaudit.AuditPublisher{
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
		ctx := coreaudit.WithSubject(ctx, coreaudit.SubjectOf(models.DMSSubject, input.ID))
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, models.EventCreateDMSKey, input, err, output)
	}()

	return mw.next.CreateDMS(ctx, input)
}

func (mw DmsAuditEventPublisher) UpdateDMS(ctx context.Context, input services.UpdateDMSInput) (output *models.DMS, err error) {
	defer func() {
		ctx := coreaudit.WithSubject(ctx, coreaudit.SubjectOf(models.DMSSubject, input.ID))
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, models.EventUpdateDMSKey, input, err, output)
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
		ctx := coreaudit.WithSubject(ctx, coreaudit.SubjectOf(models.DMSSubject, aps))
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
		ctx := coreaudit.WithSubject(ctx, coreaudit.SubjectOf(models.DMSSubject, aps))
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
		ctx := coreaudit.WithSubject(ctx, coreaudit.SubjectOf(models.DMSSubject, aps))
		// The generated private key must never be included in the audit record.
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(withESTPrincipal(ctx, authenticated()), models.EventServerKeyGenKey, map[string]any{
			"csr": csr,
			"aps": aps,
		}, err, (*models.X509Certificate)(cert))
	}()
	return mw.next.ServerKeyGen(ctx, csr, aps)
}

func (mw DmsAuditEventPublisher) BindIdentityToDevice(ctx context.Context, input services.BindIdentityToDeviceInput) (output *models.BindIdentityToDeviceOutput, err error) {
	defer func() {
		ctx := coreaudit.WithSubject(ctx, coreaudit.SubjectOf(models.DeviceSubject, input.DeviceID))
		// Inside an EST operation, the binding is attributed to the principal
		// that operation authenticated; otherwise Authz already set it.
		auditCtx := ctx
		if principals := helpers.AuthenticatedPrincipals(ctx); len(principals) > 0 {
			auditCtx = withESTPrincipal(ctx, principals)
		}
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(auditCtx, models.EventBindDeviceIdentityKey, input, err, output)
	}()

	return mw.next.BindIdentityToDevice(ctx, input)
}

func (mw DmsAuditEventPublisher) UpdateDMSMetadata(ctx context.Context, input services.UpdateDMSMetadataInput) (output *models.DMS, err error) {
	defer func() {
		ctx := coreaudit.WithSubject(ctx, coreaudit.SubjectOf(models.DMSSubject, input.ID))
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, models.EventUpdateDMSMetadataKey, input, err, output)
	}()

	return mw.next.UpdateDMSMetadata(ctx, input)
}

// withESTPrincipal attributes an EST operation, which bypasses Authz, to the
// principals the DMS authenticated. When none was authenticated, the client
// certificate the device presented is recorded as unverified.
func withESTPrincipal(ctx context.Context, principals []string) context.Context {
	if len(principals) == 0 {
		cert, ok := ctx.Value(core.LamassuContextKeyAuthCredentialStruct).(*x509.Certificate)
		if !ok || cert == nil {
			return ctx
		}
		principals = []string{"x509-unverified:" + bhelpers.CertificateIdentity(cert)}
	}
	return context.WithValue(ctx, core.LamassuContextKeyMatchedPrincipals, principals)
}

func (mw DmsAuditEventPublisher) DeleteDMS(ctx context.Context, input services.DeleteDMSInput) (err error) {
	defer func() {
		ctx := coreaudit.WithSubject(ctx, coreaudit.SubjectOf(models.DMSSubject, input.ID))
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, models.EventDeleteDMSKey, input, err, nil)
	}()

	return mw.next.DeleteDMS(ctx, input)
}
