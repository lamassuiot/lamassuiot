package eventpub

import (
	"context"

	beventpub "github.com/lamassuiot/lamassuiot/v4/backend/pkg/middlewares/eventpub"
	authzmodels "github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/service"
	coreeventpub "github.com/lamassuiot/lamassuiot/v4/core/pkg/eventpub"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
)

type policyEventPublisher struct {
	next service.PolicyService
	pub  coreeventpub.ICloudEventPublisher
}

// NewPolicyEventPublisher returns a middleware that publishes cloud events for
// mutating policy operations when they succeed.
func NewPolicyEventPublisher(pub coreeventpub.ICloudEventPublisher) func(service.PolicyService) service.PolicyService {
	return func(next service.PolicyService) service.PolicyService {
		return &policyEventPublisher{
			next: next,
			pub:  coreeventpub.NewEventPublisherWithSourceMiddleware(pub, authzmodels.AuthzSource),
		}
	}
}

func (p *policyEventPublisher) CreatePolicy(ctx context.Context, policy *authzmodels.Policy) (err error) {
	defer func() {
		if err == nil {
			// The service generates the ID when the request has none.
			ctx = setEvent(ctx, authzmodels.EventCreatePolicyKey, authzmodels.PolicySubject(policy.ID))
			p.pub.PublishCloudEvent(ctx, policy)
		}
	}()
	return p.next.CreatePolicy(ctx, policy)
}

func (p *policyEventPublisher) UpdatePolicy(ctx context.Context, policy *authzmodels.Policy) (err error) {
	ctx = setEvent(ctx, authzmodels.EventUpdatePolicyKey, authzmodels.PolicySubject(policy.ID))
	defer func() {
		if err == nil {
			p.pub.PublishCloudEvent(ctx, policy)
		}
	}()
	return p.next.UpdatePolicy(ctx, policy)
}

func (p *policyEventPublisher) DeletePolicy(ctx context.Context, policyID string) (err error) {
	ctx = setEvent(ctx, authzmodels.EventDeletePolicyKey, authzmodels.PolicySubject(policyID))
	defer func() {
		if err == nil {
			p.pub.PublishCloudEvent(ctx, map[string]string{"id": policyID})
		}
	}()
	return p.next.DeletePolicy(ctx, policyID)
}

// Pass-through methods (read-only, no events).

func (p *policyEventPublisher) GetPolicy(ctx context.Context, policyID string) (*authzmodels.Policy, error) {
	return p.next.GetPolicy(ctx, policyID)
}

func (p *policyEventPublisher) ListPolicies(ctx context.Context, queryParams *resources.QueryParameters) ([]*authzmodels.Policy, string, error) {
	return p.next.ListPolicies(ctx, queryParams)
}

func (p *policyEventPublisher) SearchPolicies(ctx context.Context, query string) ([]*authzmodels.Policy, error) {
	return p.next.SearchPolicies(ctx, query)
}
