package helpers

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	cloudevents "github.com/cloudevents/sdk-go/v2"
	"github.com/cloudevents/sdk-go/v2/event"
	"github.com/lamassuiot/lamassuiot/v4/core"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"go.opentelemetry.io/otel/trace"
)

func BuildCloudEvent(ctx context.Context, payload any) event.Event {
	event := cloudevents.NewEvent()

	event.SetSpecVersion("1.0")
	event.SetTime(time.Now())

	// Use OTEL trace ID as event ID
	spanCtx := trace.SpanFromContext(ctx).SpanContext()
	if spanCtx.HasTraceID() {
		event.SetID(fmt.Sprintf("%s-%s", spanCtx.TraceID().String(), spanCtx.SpanID().String()))
		event.SetExtension("traceid", spanCtx.TraceID().String())
		event.SetExtension("spanid", spanCtx.SpanID().String())
	} else {
		event.SetID("unknown")
	}

	event.SetData(cloudevents.ApplicationJSON, payload)

	eventSource, ok := ctx.Value(core.LamassuContextKeySource).(string)
	if ok {
		event.SetSource(fmt.Sprintf("source://%s/%s", core.LamassuContextKeySource, eventSource))
	} else {
		event.SetSource("source://unknown")
	}

	eventType, ok := ctx.Value(core.LamassuContextKeyEventType).(string)
	if ok {
		event.SetType(eventType)
	} else if typedEventType, ok := ctx.Value(core.LamassuContextKeyEventType).(models.EventType); ok {
		event.SetType(string(typedEventType))
	}

	// An empty subject means the resource is unknown: the event carries none.
	if eventSubject, ok := ctx.Value(core.LamassuContextKeyEventSubject).(string); ok && eventSubject != "" {
		event.SetSubject(eventSubject)
	}

	if eventAuthType, ok := ctx.Value(core.LamassuContextKeyAuthType).(string); ok && eventAuthType != "" {
		event.SetExtension("authtype", eventAuthType)
	}

	if eventAuthID, ok := ctx.Value(core.LamassuContextKeyAuthID).(string); ok && eventAuthID != "" {
		event.SetExtension("authid", eventAuthID)
	}

	if eventAuthCtx, ok := ctx.Value(core.LamassuContextKeyAuthContext).(map[string]any); ok && eventAuthCtx != nil {
		// extensions dont allow nested objects. Must serialize to string
		eventAuthCtxBytes, err := json.Marshal(eventAuthCtx)
		if err != nil {
			eventAuthCtxBytes = []byte("{}")
		}
		event.SetExtension("authclaims", string(eventAuthCtxBytes))
	}

	return event
}

func ParseCloudEvent(msg []byte) (*event.Event, error) {
	var event cloudevents.Event
	err := json.Unmarshal(msg, &event)
	if err != nil {
		return nil, err
	}

	return &event, nil
}

func GetEventBody[E any](cloudEvent *event.Event) (*E, error) {
	var elem *E
	if cloudEvent == nil {
		return nil, fmt.Errorf("cloud event is null")
	}

	if cloudEvent.Data() == nil {
		return nil, fmt.Errorf("cloud event data is null")
	}

	eventDataBytes := cloudEvent.Data()
	err := json.Unmarshal(eventDataBytes, &elem)
	return elem, err
}
