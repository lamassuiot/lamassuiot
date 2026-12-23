package audit

import (
	"context"

	authzmodels "github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/service"
	coreaudit "github.com/lamassuiot/lamassuiot/v4/core/pkg/audit"
	coreeventpub "github.com/lamassuiot/lamassuiot/v4/core/pkg/eventpub"
	coremodels "github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
)

type principalAuditPublisher struct {
	next     service.PrincipalService
	auditPub coreaudit.AuditPublisher
}

// NewPrincipalAuditPublisher wraps a PrincipalService and publishes audit records for
// every mutating call (success or failure).
func NewPrincipalAuditPublisher(audit coreaudit.AuditPublisher) func(service.PrincipalService) service.PrincipalService {
	return func(next service.PrincipalService) service.PrincipalService {
		return &principalAuditPublisher{
			next: next,
			auditPub: coreaudit.AuditPublisher{
				ICloudEventPublisher: coreeventpub.NewEventPublisherWithSourceMiddleware(audit, authzmodels.AuthzSource),
			},
		}
	}
}

func (p *principalAuditPublisher) CreatePrincipal(ctx context.Context, principal *authzmodels.Principal) (err error) {
	defer func() {
		ctx := coreaudit.WithSubject(ctx, coreaudit.SubjectOf(authzmodels.PrincipalSubject, principal.ID))
		p.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, authzmodels.EventCreatePrincipalKey, principal, err, principal)
	}()
	return p.next.CreatePrincipal(ctx, principal)
}

func (p *principalAuditPublisher) UpdatePrincipal(ctx context.Context, principal *authzmodels.Principal) (err error) {
	defer func() {
		ctx := coreaudit.WithSubject(ctx, coreaudit.SubjectOf(authzmodels.PrincipalSubject, principal.ID))
		p.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, authzmodels.EventUpdatePrincipalKey, principal, err, principal)
	}()
	return p.next.UpdatePrincipal(ctx, principal)
}

func (p *principalAuditPublisher) DeletePrincipal(ctx context.Context, id string) (err error) {
	defer func() {
		ctx := coreaudit.WithSubject(ctx, coreaudit.SubjectOf(authzmodels.PrincipalSubject, id))
		p.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, authzmodels.EventDeletePrincipalKey, map[string]string{"id": id}, err, nil)
	}()
	return p.next.DeletePrincipal(ctx, id)
}

func (p *principalAuditPublisher) GrantPolicy(ctx context.Context, principalID, policyID, grantedBy string) (err error) {
	input := map[string]string{"principal_id": principalID, "policy_id": policyID, "granted_by": grantedBy}
	defer func() {
		ctx := coreaudit.WithSubject(ctx, grantSubject(principalID, policyID))
		p.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, authzmodels.EventGrantPolicyKey, input, err, nil)
	}()
	return p.next.GrantPolicy(ctx, principalID, policyID, grantedBy)
}

func (p *principalAuditPublisher) RevokePolicy(ctx context.Context, principalID, policyID string) (err error) {
	input := map[string]string{"principal_id": principalID, "policy_id": policyID}
	defer func() {
		ctx := coreaudit.WithSubject(ctx, grantSubject(principalID, policyID))
		p.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, authzmodels.EventRevokePolicyKey, input, err, nil)
	}()
	return p.next.RevokePolicy(ctx, principalID, policyID)
}

// Pass-through methods.

func (p *principalAuditPublisher) GetPrincipal(ctx context.Context, id string) (*authzmodels.Principal, error) {
	return p.next.GetPrincipal(ctx, id)
}

func (p *principalAuditPublisher) GetPrincipalWithPolicies(ctx context.Context, id string) (*authzmodels.Principal, error) {
	return p.next.GetPrincipalWithPolicies(ctx, id)
}

func (p *principalAuditPublisher) ListPrincipals(ctx context.Context, queryParams *resources.QueryParameters) ([]*authzmodels.Principal, string, error) {
	return p.next.ListPrincipals(ctx, queryParams)
}

func (p *principalAuditPublisher) GetPrincipalPolicies(ctx context.Context, principalID string, queryParams *resources.QueryParameters) ([]authzmodels.PrincipalPolicy, string, error) {
	return p.next.GetPrincipalPolicies(ctx, principalID, queryParams)
}

func (p *principalAuditPublisher) CountPolicyPrincipals(ctx context.Context, policyID string) (int64, error) {
	return p.next.CountPolicyPrincipals(ctx, policyID)
}

func (p *principalAuditPublisher) AssociatePrincipal(ctx context.Context, tenantID, principalID, associatedBy string) error {
	return p.next.AssociatePrincipal(ctx, tenantID, principalID, associatedBy)
}

func (p *principalAuditPublisher) DisassociatePrincipal(ctx context.Context, tenantID, principalID string) error {
	return p.next.DisassociatePrincipal(ctx, tenantID, principalID)
}

func (p *principalAuditPublisher) GetTenantPrincipals(ctx context.Context, tenantID string, queryParams *resources.QueryParameters) ([]authzmodels.TenantPrincipal, string, error) {
	return p.next.GetTenantPrincipals(ctx, tenantID, queryParams)
}

func (p *principalAuditPublisher) GetAccessibleTenants(ctx context.Context, principalIDs []string) ([]coremodels.Tenant, error) {
	return p.next.GetAccessibleTenants(ctx, principalIDs)
}

// grantSubject names the grant of a policy to a principal, or none when either
// id is unknown.
func grantSubject(principalID, policyID string) string {
	if principalID == "" || policyID == "" {
		return ""
	}
	return authzmodels.PrincipalPolicySubject(principalID, policyID)
}
