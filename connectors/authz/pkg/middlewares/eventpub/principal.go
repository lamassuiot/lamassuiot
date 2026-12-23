package eventpub

import (
	"context"

	authzmodels "github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/service"
	core "github.com/lamassuiot/lamassuiot/v4/core"
	coreeventpub "github.com/lamassuiot/lamassuiot/v4/core/pkg/eventpub"
	coremodels "github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
)

type principalEventPublisher struct {
	next service.PrincipalService
	pub  coreeventpub.ICloudEventPublisher
}

// NewPrincipalEventPublisher returns a middleware that publishes cloud events for
// mutating principal operations when they succeed.
func NewPrincipalEventPublisher(pub coreeventpub.ICloudEventPublisher) func(service.PrincipalService) service.PrincipalService {
	return func(next service.PrincipalService) service.PrincipalService {
		return &principalEventPublisher{
			next: next,
			pub:  coreeventpub.NewEventPublisherWithSourceMiddleware(pub, authzmodels.AuthzSource),
		}
	}
}

func setEvent(ctx context.Context, eventType coremodels.EventType, subject string) context.Context {
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, eventType)
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, subject)
	return ctx
}

func (p *principalEventPublisher) CreatePrincipal(ctx context.Context, principal *authzmodels.Principal) (err error) {
	defer func() {
		if err == nil {
			ctx = setEvent(ctx, authzmodels.EventCreatePrincipalKey, authzmodels.PrincipalSubject(principal.ID))
			p.pub.PublishCloudEvent(ctx, principal)
		}
	}()
	return p.next.CreatePrincipal(ctx, principal)
}

func (p *principalEventPublisher) UpdatePrincipal(ctx context.Context, principal *authzmodels.Principal) (err error) {
	ctx = setEvent(ctx, authzmodels.EventUpdatePrincipalKey, authzmodels.PrincipalSubject(principal.ID))
	defer func() {
		if err == nil {
			p.pub.PublishCloudEvent(ctx, principal)
		}
	}()
	return p.next.UpdatePrincipal(ctx, principal)
}

func (p *principalEventPublisher) DeletePrincipal(ctx context.Context, id string) (err error) {
	ctx = setEvent(ctx, authzmodels.EventDeletePrincipalKey, authzmodels.PrincipalSubject(id))
	defer func() {
		if err == nil {
			p.pub.PublishCloudEvent(ctx, map[string]string{"id": id})
		}
	}()
	return p.next.DeletePrincipal(ctx, id)
}

func (p *principalEventPublisher) GrantPolicy(ctx context.Context, principalID, policyID, grantedBy string) (err error) {
	ctx = setEvent(ctx, authzmodels.EventGrantPolicyKey, authzmodels.PrincipalPolicySubject(principalID, policyID))
	defer func() {
		if err == nil {
			p.pub.PublishCloudEvent(ctx, map[string]string{"principal_id": principalID, "policy_id": policyID, "granted_by": grantedBy})
		}
	}()
	return p.next.GrantPolicy(ctx, principalID, policyID, grantedBy)
}

func (p *principalEventPublisher) RevokePolicy(ctx context.Context, principalID, policyID string) (err error) {
	ctx = setEvent(ctx, authzmodels.EventRevokePolicyKey, authzmodels.PrincipalPolicySubject(principalID, policyID))
	defer func() {
		if err == nil {
			p.pub.PublishCloudEvent(ctx, map[string]string{"principal_id": principalID, "policy_id": policyID})
		}
	}()
	return p.next.RevokePolicy(ctx, principalID, policyID)
}

// Pass-through methods (read-only, no events).

func (p *principalEventPublisher) GetPrincipal(ctx context.Context, id string) (*authzmodels.Principal, error) {
	return p.next.GetPrincipal(ctx, id)
}

func (p *principalEventPublisher) GetPrincipalWithPolicies(ctx context.Context, id string) (*authzmodels.Principal, error) {
	return p.next.GetPrincipalWithPolicies(ctx, id)
}

func (p *principalEventPublisher) ListPrincipals(ctx context.Context, queryParams *resources.QueryParameters) ([]*authzmodels.Principal, string, error) {
	return p.next.ListPrincipals(ctx, queryParams)
}

func (p *principalEventPublisher) GetPrincipalPolicies(ctx context.Context, principalID string, queryParams *resources.QueryParameters) ([]authzmodels.PrincipalPolicy, string, error) {
	return p.next.GetPrincipalPolicies(ctx, principalID, queryParams)
}

func (p *principalEventPublisher) CountPolicyPrincipals(ctx context.Context, policyID string) (int64, error) {
	return p.next.CountPolicyPrincipals(ctx, policyID)
}

func (p *principalEventPublisher) AssociatePrincipal(ctx context.Context, tenantID, principalID, associatedBy string) error {
	return p.next.AssociatePrincipal(ctx, tenantID, principalID, associatedBy)
}

func (p *principalEventPublisher) DisassociatePrincipal(ctx context.Context, tenantID, principalID string) error {
	return p.next.DisassociatePrincipal(ctx, tenantID, principalID)
}

func (p *principalEventPublisher) GetTenantPrincipals(ctx context.Context, tenantID string, queryParams *resources.QueryParameters) ([]authzmodels.TenantPrincipal, string, error) {
	return p.next.GetTenantPrincipals(ctx, tenantID, queryParams)
}

func (p *principalEventPublisher) GetAccessibleTenants(ctx context.Context, principalIDs []string) ([]coremodels.Tenant, error) {
	return p.next.GetAccessibleTenants(ctx, principalIDs)
}
