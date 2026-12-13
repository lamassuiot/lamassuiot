package eventpub

import (
	"context"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/service"
	"github.com/lamassuiot/lamassuiot/v4/core"
	"github.com/stretchr/testify/require"
)

type createPrincipalService struct{ service.PrincipalService }

func (createPrincipalService) CreatePrincipal(_ context.Context, p *models.Principal) error {
	p.ID = "generated"
	return nil
}

type eventCapture struct{ subject string }

func (c *eventCapture) PublishCloudEvent(ctx context.Context, _ any) {
	c.subject, _ = ctx.Value(core.LamassuContextKeyEventSubject).(string)
}
func TestCreatePrincipalEventUsesGeneratedID(t *testing.T) {
	c := &eventCapture{}
	svc := NewPrincipalEventPublisher(c)(createPrincipalService{})
	require.NoError(t, svc.CreatePrincipal(context.Background(), &models.Principal{}))
	require.Equal(t, "principal/generated", c.subject)
}
