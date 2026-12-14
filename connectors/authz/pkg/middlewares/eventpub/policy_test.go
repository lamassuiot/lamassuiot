package eventpub

import (
	"context"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/service"
	"github.com/stretchr/testify/require"
)

type createPolicyService struct{ service.PolicyService }

func (createPolicyService) CreatePolicy(_ context.Context, p *models.Policy) error {
	p.ID = "generated"
	return nil
}

func TestCreatePolicyEventUsesGeneratedID(t *testing.T) {
	c := &eventCapture{}
	svc := NewPolicyEventPublisher(c)(createPolicyService{})
	require.NoError(t, svc.CreatePolicy(context.Background(), &models.Policy{}))
	require.Equal(t, "policy/generated", c.subject)
}
