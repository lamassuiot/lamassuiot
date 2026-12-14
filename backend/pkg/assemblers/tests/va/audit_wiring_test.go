package va

import (
	"context"
	"testing"
	"time"
	"uuid"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/eventbus"
	audit "github.com/lamassuiot/lamassuiot/v4/backend/pkg/middlewares/audit"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

func TestAssembledCRLPublishesAuditForJob(t *testing.T) {
	svc, err := StartVAServiceTestServer(t)
	require.NoError(t, err)
	sub, err := eventbus.NewEventBusSubscriber(serverTest.EventBus.Config, uuid.NewV7().String(), logrus.NewEntry(logrus.New()))
	require.NoError(t, err)
	defer sub.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	messages, err := sub.Subscribe(ctx, "audit.va.crl-settings.delete")
	require.NoError(t, err)
	require.Error(t, svc.CRLService.DeleteCRLSettings(helpers.InitJobContext("test-crl-job"), services.DeleteCRLSettingsInput{}))
	select {
	case msg := <-messages:
		require.NotNil(t, msg)
		defer msg.Ack()
		event, err := helpers.ParseCloudEvent(msg.Payload)
		require.NoError(t, err)
		var body audit.AuditBody
		require.NoError(t, event.DataAs(&body))
		require.Equal(t, []string{"system:job:test-crl-job"}, body.Principals)
		require.Equal(t, audit.OutcomeFailure, body.Outcome)
	case <-ctx.Done():
		t.Fatal("assembled CRL service did not publish an audit event")
	}
}
