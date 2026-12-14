package helpers

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	cloudevents "github.com/cloudevents/sdk-go/v2"
	"github.com/lamassuiot/lamassuiot/v4/core"
	"github.com/stretchr/testify/assert"
)

func TestBuildCloudEvent(t *testing.T) {
	eventType := "com.example.event"
	eventSource := "my/source"
	payload := map[string]string{"key": "value"}

	ctx := context.Background()
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, eventType)
	ctx = context.WithValue(ctx, core.LamassuContextKeySource, eventSource)

	event := BuildCloudEvent(ctx, payload)

	assert.Equal(t, "1.0", event.SpecVersion())
	assert.Equal(t, "source://lamassu.io/ctx/source/my/source", event.Source())
	assert.Equal(t, eventType, event.Type())
	assert.WithinDuration(t, time.Now(), event.Time(), time.Second)
	assert.NotEmpty(t, event.ID())
	assert.Equal(t, cloudevents.ApplicationJSON, event.DataContentType())

	var eventData map[string]string
	err := json.Unmarshal(event.Data(), &eventData)
	assert.NoError(t, err)
	assert.Equal(t, payload, eventData)
}

// An event names the resource of its context subject, and none when the
// subject is empty or missing: a failed creation has no resource to name.
func TestBuildCloudEventSubject(t *testing.T) {
	for name, tc := range map[string]struct {
		ctx  context.Context
		want string
	}{
		"set":     {context.WithValue(context.Background(), core.LamassuContextKeyEventSubject, "ca/ca-1"), "ca/ca-1"},
		"empty":   {context.WithValue(context.Background(), core.LamassuContextKeyEventSubject, ""), ""},
		"missing": {context.Background(), ""},
	} {
		t.Run(name, func(t *testing.T) {
			event := BuildCloudEvent(tc.ctx, nil)
			assert.Equal(t, tc.want, event.Subject())
			raw, err := json.Marshal(event)
			assert.NoError(t, err)
			assert.Equal(t, tc.want != "", hasKey(t, raw, "subject"), "subject attribute in the serialized event")
		})
	}
}

func hasKey(t *testing.T, raw []byte, key string) bool {
	t.Helper()
	var fields map[string]any
	assert.NoError(t, json.Unmarshal(raw, &fields))
	_, ok := fields[key]
	return ok
}

func TestParseCloudEvent(t *testing.T) {
	eventType := "com.example.event"
	eventSource := "/my/source"
	payload := map[string]string{"key": "value"}

	ctx := context.Background()
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, eventType)
	ctx = context.WithValue(ctx, core.LamassuContextKeySource, eventSource)

	originalEvent := BuildCloudEvent(ctx, payload)
	eventBytes, err := json.Marshal(originalEvent)
	assert.NoError(t, err)

	parsedEvent, err := ParseCloudEvent(eventBytes)
	assert.NoError(t, err)
	assert.Equal(t, originalEvent.SpecVersion(), parsedEvent.SpecVersion())
	assert.Equal(t, originalEvent.Type(), parsedEvent.Type())
	assert.Equal(t, originalEvent.Source(), parsedEvent.Source())
	parsedPayload, err := GetEventBody[map[string]string](parsedEvent)
	assert.NoError(t, err)
	assert.Equal(t, payload, *parsedPayload)
}

func TestGetEventBody(t *testing.T) {
	eventType := "com.example.event"
	eventSource := "/my/source"
	payload := map[string]string{"key": "value"}

	ctx := context.Background()
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, eventType)
	ctx = context.WithValue(ctx, core.LamassuContextKeySource, eventSource)

	event := BuildCloudEvent(ctx, payload)

	var eventData map[string]string
	err := json.Unmarshal(event.Data(), &eventData)
	assert.NoError(t, err)
	assert.Equal(t, payload, eventData)

	body, err := GetEventBody[map[string]string](&event)
	assert.NoError(t, err)
	assert.Equal(t, payload, *body)
}

func TestGetEventBodyNullEvent(t *testing.T) {
	_, err := GetEventBody[map[string]string](nil)
	assert.Error(t, err)
	assert.Equal(t, "cloud event is null", err.Error())
}

func TestGetEventBodyNullData(t *testing.T) {
	event := cloudevents.NewEvent()
	_, err := GetEventBody[map[string]string](&event)
	assert.Error(t, err)
	assert.Equal(t, "cloud event data is null", err.Error())
}

