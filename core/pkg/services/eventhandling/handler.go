package eventhandling

import (
	"context"
	"fmt"

	"github.com/ThreeDotsLabs/watermill/message"
	"github.com/cloudevents/sdk-go/v2/event"
	"github.com/lamassuiot/lamassuiot/v4/core"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/sirupsen/logrus"
)

type EventHandler interface {
	HandleMessage(*message.Message) error
}

type CloudEventHandler struct {
	Logger      *logrus.Entry
	DispatchMap map[string]func(context.Context, *event.Event) error
}

func (h CloudEventHandler) HandleMessage(m *message.Message) error {
	h.Logger.Infof("Received event: %s", m.Payload)
	event, err := helpers.ParseCloudEvent(m.Payload)
	if err != nil {
		err = fmt.Errorf("something went wrong while processing cloud event: %s", err)
		h.Logger.Error(err)
		return err
	}

	handler, ok := h.DispatchMap[event.Type()]
	if !ok {
		h.Logger.Warnf("No handler found for event type: %s", event.Type())

		handler, ok = h.DispatchMap[string(models.EventAnyKey)]
		if !ok {
			h.Logger.Warnf("No default handler found for event type: %s", event.Type())
			return nil
		}
	}

	ctx := getContextFromMessage(m)

	err = handler(ctx, event)

	if err != nil {
		h.Logger.Errorf("Something went wrong while handling event: %s", err)
	}

	return err
}

func getContextFromMessage(m *message.Message) context.Context {
	ctx := m.Context()

	//Set source in context from metadata
	ebSource := m.Metadata.Get(core.LamassuContextKeySource)
	if ebSource == "" {
		ebSource = "unknown"
	}
	ctx = context.WithValue(ctx, core.LamassuContextKeySource, fmt.Sprintf("eventbus-%s", ebSource))

	//Set request ID in context from metadata
	//TODO: we will need to change this to use the request ID once OTEL tracing is implemented
	ebRequestID := m.Metadata.Get(core.LamassuContextKeyRequestID)
	if ebRequestID == "" {
		ebRequestID = "unknown"
	}
	ctx = context.WithValue(ctx, core.LamassuContextKeyRequestID, ebRequestID)

	// An event handler is a system actor. Message contexts are not a trusted
	// mechanism for carrying an initiating principal across a broker.
	ctx = context.WithValue(ctx, core.LamassuContextKeyMatchedPrincipals, []string(nil))
	ctx = context.WithValue(ctx, core.LamassuContextKeyAuthType, "system")
	ctx = context.WithValue(ctx, core.LamassuContextKeyAuthID, "eventbus")

	return ctx
}
