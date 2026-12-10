// SPDX-License-Identifier: AGPL-3.0-only

package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	cloudevents "github.com/cloudevents/sdk-go/v2"
	"github.com/gin-gonic/gin"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/assemblers/tests"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/config"
	outputchannels "github.com/lamassuiot/lamassuiot/v4/backend/pkg/services/alerts/output_channels"
	"github.com/lamassuiot/lamassuiot/v4/core"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	smtpmock "github.com/mocktools/go-smtp-mock/v2"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestManageSuscriptions(t *testing.T) {
	err := serverTest.BeforeEach()
	if err != nil {
		t.Fatalf("BeforeEach failed: %s", err)
	}

	clients := []struct {
		name string
		svc  services.AlertsService
	}{
		{name: "Service", svc: serverTest.Alerts.Service},
		{name: "HttpSDK", svc: serverTest.Alerts.HttpAlertsManagerSDK},
	}

	for _, client := range clients {
		t.Run(client.name, func(t *testing.T) {
			svc := client.svc
			user1 := client.name + "-user1"
			user2 := client.name + "-user2"
			channel := models.Channel{
				Type: models.ChannelTypeWebhook,
				Name: "webhook",
				Config: models.WebhookChannelConfig{
					WebhookURL: "http://localhost:8080"}}

			user1Subs, err := svc.Subscribe(context.TODO(), &services.SubscribeInput{UserID: user1, EventType: models.EventCreateCAKey, Channel: channel})
			if err != nil {
				t.Fatalf("could not subscribe user1: %s", err)
			}
			if assert.Len(t, user1Subs, 1, "subscribe should return the user's subscriptions") {
				assert.Equal(t, models.EventCreateCAKey, user1Subs[0].EventType, "event type must be stored")
				assert.Equal(t, user1, user1Subs[0].UserID)
			}
			user1SubsId := user1Subs[0].ID

			user2Subs, err := svc.Subscribe(context.TODO(), &services.SubscribeInput{UserID: user2, EventType: models.EventCreateCAKey, Channel: channel})
			if err != nil {
				t.Fatalf("could not subscribe user2: %s", err)
			}
			assert.Len(t, user2Subs, 1)
			user2SubsId := user2Subs[0].ID

			user2Subs, err = svc.Subscribe(context.TODO(), &services.SubscribeInput{UserID: user2, EventType: models.EventCreateDMSKey, Channel: channel})
			if err != nil {
				t.Fatalf("could not subscribe user2: %s", err)
			}
			assert.Len(t, user2Subs, 2, "subscribe should return all of the user's subscriptions")

			subscriptions, err := svc.GetUserSubscriptions(context.TODO(), &services.GetUserSubscriptionsInput{UserID: user1})
			if err != nil {
				t.Fatalf("could not get subscriptions for user1: %s", err)
			}
			if assert.Len(t, subscriptions, 1, "user1 should have 1 subscription") {
				assert.Equal(t, user1SubsId, subscriptions[0].ID)
				assert.Equal(t, models.EventCreateCAKey, subscriptions[0].EventType)
			}

			subscriptions, err = svc.GetUserSubscriptions(context.TODO(), &services.GetUserSubscriptionsInput{UserID: user2})
			if err != nil {
				t.Fatalf("could not get subscriptions for user2: %s", err)
			}
			assert.Len(t, subscriptions, 2, "user2 should have 2 subscriptions")
			eventTypes := []models.EventType{}
			for _, sub := range subscriptions {
				eventTypes = append(eventTypes, sub.EventType)
			}
			assert.ElementsMatch(t, []models.EventType{models.EventCreateCAKey, models.EventCreateDMSKey}, eventTypes)

			// Unsubscribe
			remaining, err := svc.Unsubscribe(context.TODO(), &services.UnsubscribeInput{UserID: user1, SubscriptionID: user1SubsId})
			if err != nil {
				t.Fatalf("could not unsubscribe user1: %s", err)
			}
			assert.Empty(t, remaining, "unsubscribe should return the user's remaining subscriptions")

			subscriptions, err = svc.GetUserSubscriptions(context.TODO(), &services.GetUserSubscriptionsInput{UserID: user1})
			if err != nil {
				t.Fatalf("could not get subscriptions for user1: %s", err)
			}
			assert.Empty(t, subscriptions, "user1 should have 0 subscriptions")

			remaining, err = svc.Unsubscribe(context.TODO(), &services.UnsubscribeInput{UserID: user2, SubscriptionID: user2SubsId})
			if err != nil {
				t.Fatalf("could not unsubscribe user2: %s", err)
			}
			if assert.Len(t, remaining, 1, "unsubscribe should return the user's remaining subscriptions") {
				assert.Equal(t, models.EventCreateDMSKey, remaining[0].EventType)
			}

			subscriptions, err = svc.GetUserSubscriptions(context.TODO(), &services.GetUserSubscriptionsInput{UserID: user2})
			if err != nil {
				t.Fatalf("could not get subscriptions for user2: %s", err)
			}
			assert.Len(t, subscriptions, 1, "user2 should have 1 subscription")
		})
	}
}

func TestSubscribeRejectsEmptyEventType(t *testing.T) {
	err := serverTest.BeforeEach()
	if err != nil {
		t.Fatalf("BeforeEach failed: %s", err)
	}

	alertsTest := serverTest.Alerts
	userID := "empty-event-type-user"
	channel := models.Channel{
		Type: models.ChannelTypeWebhook,
		Name: "webhook",
		Config: models.WebhookChannelConfig{
			WebhookURL: "http://localhost:8080"}}

	_, err = alertsTest.Service.Subscribe(context.TODO(), &services.SubscribeInput{UserID: userID, Channel: channel})
	assert.ErrorIs(t, err, errs.ErrValidateBadRequest)

	_, err = alertsTest.HttpAlertsManagerSDK.Subscribe(context.TODO(), &services.SubscribeInput{UserID: userID, Channel: channel})
	assert.ErrorIs(t, err, errs.ErrValidateBadRequest, "the HTTP API must reject a subscription without an event type")

	body, err := json.Marshal(map[string]any{"channel": channel})
	if err != nil {
		t.Fatalf("could not encode subscribe body: %s", err)
	}
	res, err := tests.NewTestHTTPClient().Post(fmt.Sprintf("http://127.0.0.1:%d/v1/user/%s/subscribe", alertsTest.Port, userID), "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("could not call subscribe endpoint: %s", err)
	}
	res.Body.Close()
	assert.Equal(t, http.StatusBadRequest, res.StatusCode)

	subscriptions, err := alertsTest.Service.GetUserSubscriptions(context.TODO(), &services.GetUserSubscriptionsInput{UserID: userID})
	if err != nil {
		t.Fatalf("could not get subscriptions: %s", err)
	}
	assert.Empty(t, subscriptions, "subscriptions without an event type must not be stored")
}

func TestUnsubscribeRejectsUnknownSubscription(t *testing.T) {
	err := serverTest.BeforeEach()
	if err != nil {
		t.Fatalf("BeforeEach failed: %s", err)
	}

	alertsTest := serverTest.Alerts
	channel := models.Channel{
		Type: models.ChannelTypeWebhook,
		Name: "webhook",
		Config: models.WebhookChannelConfig{
			WebhookURL: "http://localhost:8080"}}

	ownerSubs, err := alertsTest.Service.Subscribe(context.TODO(), &services.SubscribeInput{UserID: "owner", EventType: models.EventCreateCAKey, Channel: channel})
	if err != nil {
		t.Fatalf("could not subscribe owner: %s", err)
	}
	require.Len(t, ownerSubs, 1)
	ownerSubID := ownerSubs[0].ID

	clients := []struct {
		name string
		svc  services.AlertsService
	}{
		{name: "Service", svc: alertsTest.Service},
		{name: "HttpSDK", svc: alertsTest.HttpAlertsManagerSDK},
	}
	for _, client := range clients {
		t.Run(client.name, func(t *testing.T) {
			_, err := client.svc.Unsubscribe(context.TODO(), &services.UnsubscribeInput{UserID: "owner", SubscriptionID: "does-not-exist"})
			assert.ErrorIs(t, err, errs.ErrSubscriptionNotFound, "unknown subscription ID")

			_, err = client.svc.Unsubscribe(context.TODO(), &services.UnsubscribeInput{UserID: "other-user", SubscriptionID: ownerSubID})
			assert.ErrorIs(t, err, errs.ErrSubscriptionNotFound, "subscription of another user")
		})
	}

	res, err := tests.NewTestHTTPClient().Post(fmt.Sprintf("http://127.0.0.1:%d/v1/user/owner/unsubscribe/does-not-exist", alertsTest.Port), "application/json", nil)
	if err != nil {
		t.Fatalf("could not call unsubscribe endpoint: %s", err)
	}
	res.Body.Close()
	assert.Equal(t, http.StatusNotFound, res.StatusCode)

	subscriptions, err := alertsTest.Service.GetUserSubscriptions(context.TODO(), &services.GetUserSubscriptionsInput{UserID: "owner"})
	if err != nil {
		t.Fatalf("could not get subscriptions: %s", err)
	}
	assert.Len(t, subscriptions, 1, "the owner's subscription must not be removed")
}

func TestGetLastEvents(t *testing.T) {
	err := serverTest.BeforeEach()
	if err != nil {
		t.Fatalf("BeforeEach failed: %s", err)
	}

	alertsTest := serverTest.Alerts
	eventSamples := []models.AlertLatestEvent{}
	_, err = alertsTest.Service.GetLatestEventsPerEventType(context.TODO(), &services.GetLatestEventsPerEventTypeInput{
		ExhaustiveRun: true,
		ApplyFunc: func(ev models.AlertLatestEvent) {
			eventSamples = append(eventSamples, ev)
		},
	})
	if err != nil {
		t.Fatalf("could not get latest events: %s", err)
	}
	assert.Equal(t, 0, len(eventSamples), "should have 0 events")

	eventType := models.EventCreateCAKey
	eventSource := "test://source"
	payload := map[string]string{"key": "value"}
	ctx := context.Background()
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, eventType)
	ctx = context.WithValue(ctx, core.LamassuContextKeySource, eventSource)
	event := helpers.BuildCloudEvent(ctx, payload)

	err = alertsTest.Service.HandleEvent(context.TODO(), &services.HandleEventInput{Event: event})
	if err != nil {
		t.Fatalf("could not handle event: %s", err)
	}

	err = alertsTest.Service.HandleEvent(context.TODO(), &services.HandleEventInput{Event: event})
	if err != nil {
		t.Fatalf("could not handle event: %s", err)
	}

	eventSamples = []models.AlertLatestEvent{}
	_, err = alertsTest.Service.GetLatestEventsPerEventType(context.TODO(), &services.GetLatestEventsPerEventTypeInput{
		ExhaustiveRun: true,
		ApplyFunc: func(ev models.AlertLatestEvent) {
			eventSamples = append(eventSamples, ev)
		},
	})
	if err != nil {
		t.Fatalf("could not get latest events: %s", err)
	}
	assert.Equal(t, 1, len(eventSamples), "should have 1 events")
	assert.Equal(t, eventType, eventSamples[0].EventType, "should have the same event type")

	ctx = context.Background()
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, models.EventCreateDMSKey)
	ctx = context.WithValue(ctx, core.LamassuContextKeySource, eventSource)
	event = helpers.BuildCloudEvent(ctx, payload)
	err = alertsTest.Service.HandleEvent(context.TODO(), &services.HandleEventInput{Event: event})
	if err != nil {
		t.Fatalf("could not handle event: %s", err)
	}
	eventSamples = []models.AlertLatestEvent{}
	_, err = alertsTest.Service.GetLatestEventsPerEventType(context.TODO(), &services.GetLatestEventsPerEventTypeInput{
		ExhaustiveRun: true,
		ApplyFunc: func(ev models.AlertLatestEvent) {
			eventSamples = append(eventSamples, ev)
		},
	})
	if err != nil {
		t.Fatalf("could not get latest events: %s", err)
	}
	assert.Equal(t, 2, len(eventSamples), "should have 2 events")
}

func setupMockOutputChannel(mock *MockOutputService) {

	builder := func(c models.Channel, smtpServer config.SMTPServer) (outputchannels.NotificationSenderService, error) {
		return mock, nil
	}
	outputchannels.RegisterOutputServiceBuilder(models.ChannelType("MOCK"), builder)
}

type MockOutputService struct {
	mock.Mock
}

func (m *MockOutputService) SendNotification(logger *logrus.Entry, ctx context.Context, event cloudevents.Event) error {
	args := m.Called(ctx, event)
	return args.Error(0)
}

// The API names of the latest events (seen_at, counter) differ from their
// database columns (last_seen, total_seen): filters, sorts and bookmarks must
// work with the API names.
func TestFilterAndSortLatestEvents(t *testing.T) {
	clients := []struct {
		name string
		svc  func() services.AlertsService
	}{
		{name: "Service", svc: func() services.AlertsService { return serverTest.Alerts.Service }},
		{name: "HttpSDK", svc: func() services.AlertsService { return serverTest.Alerts.HttpAlertsManagerSDK }},
	}

	for _, client := range clients {
		t.Run(client.name, func(t *testing.T) {
			err := serverTest.BeforeEach()
			if err != nil {
				t.Fatalf("BeforeEach failed: %s", err)
			}

			alertsTest := serverTest.Alerts
			start := time.Now().Add(-time.Minute)
			emit := func(eventType models.EventType, times int) {
				ctx := context.WithValue(context.Background(), core.LamassuContextKeyEventType, eventType)
				ctx = context.WithValue(ctx, core.LamassuContextKeySource, "test://source")
				for range times {
					err := alertsTest.Service.HandleEvent(context.TODO(), &services.HandleEventInput{Event: helpers.BuildCloudEvent(ctx, map[string]string{"key": "value"})})
					if err != nil {
						t.Fatalf("could not handle event: %s", err)
					}
				}
			}
			emit(models.EventCreateCAKey, 3)
			emit(models.EventCreateDMSKey, 1)

			list := func(qp *resources.QueryParameters) ([]models.EventType, string) {
				t.Helper()
				got := []models.EventType{}
				next, err := client.svc().GetLatestEventsPerEventType(context.TODO(), &services.GetLatestEventsPerEventTypeInput{
					QueryParameters: qp,
					ApplyFunc:       func(ev models.AlertLatestEvent) { got = append(got, ev.EventType) },
				})
				if err != nil {
					t.Fatalf("could not get latest events: %s", err)
				}
				return got, next
			}

			got, _ := list(&resources.QueryParameters{Filters: []resources.FilterOption{
				{Field: "counter", FilterOperation: resources.NumberGreaterOrEqualThan, Value: "2"},
			}})
			assert.Equal(t, []models.EventType{models.EventCreateCAKey}, got, "filter by counter")

			got, _ = list(&resources.QueryParameters{Filters: []resources.FilterOption{
				{Field: "seen_at", FilterOperation: resources.DateAfter, Value: start.Format(time.RFC3339)},
			}})
			assert.ElementsMatch(t, []models.EventType{models.EventCreateCAKey, models.EventCreateDMSKey}, got, "filter by seen_at")

			got, _ = list(&resources.QueryParameters{Filters: []resources.FilterOption{
				{Field: "seen_at", FilterOperation: resources.DateAfter, Value: time.Now().Add(time.Hour).Format(time.RFC3339)},
			}})
			assert.Empty(t, got, "filter by seen_at in the future")

			got, _ = list(&resources.QueryParameters{Sort: resources.SortOptions{SortField: "counter", SortMode: resources.SortModeAsc}})
			assert.Equal(t, []models.EventType{models.EventCreateDMSKey, models.EventCreateCAKey}, got, "sort by counter")

			got, _ = list(&resources.QueryParameters{Sort: resources.SortOptions{SortField: "seen_at", SortMode: resources.SortModeDesc}})
			assert.Equal(t, []models.EventType{models.EventCreateDMSKey, models.EventCreateCAKey}, got, "sort by seen_at")

			// The bookmark of the first page carries the sort and filter to the next one
			page1, next := list(&resources.QueryParameters{
				PageSize: 1,
				Sort:     resources.SortOptions{SortField: "counter", SortMode: resources.SortModeDesc},
				Filters:  []resources.FilterOption{{Field: "counter", FilterOperation: resources.NumberGreaterOrEqualThan, Value: "1"}},
			})
			assert.Equal(t, []models.EventType{models.EventCreateCAKey}, page1, "first page")
			if assert.NotEmpty(t, next, "first page should return a bookmark") {
				page2, next := list(&resources.QueryParameters{NextBookmark: next})
				assert.Equal(t, []models.EventType{models.EventCreateDMSKey}, page2, "second page")
				assert.Empty(t, next, "second page is the last one")
			}
		})
	}
}

func TestSubscriptionWithJSONPathFilter(t *testing.T) {

	outChannelMock := new(MockOutputService)

	outChannelMock.On("SendNotification", mock.Anything, mock.Anything, mock.Anything).Return(nil)

	setupMockOutputChannel(outChannelMock)

	err := serverTest.BeforeEach()
	if err != nil {
		t.Fatalf("BeforeEach failed: %s", err)
	}

	alertsTest := serverTest.Alerts

	alertsTest.Service.Subscribe(context.TODO(),
		&services.SubscribeInput{
			UserID:    "user1",
			EventType: models.EventCreateCAKey,
			Channel: models.Channel{
				Type: models.ChannelType("MOCK"),
			},
			Conditions: []models.SubscriptionCondition{
				{
					Condition: "$.data[?(@.name == 'John')]",
					Type:      models.JSONPath,
				},
			},
		},
	)

	eventType := models.EventCreateCAKey
	eventSource := "test://source"
	ctx := context.Background()
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, eventType)
	ctx = context.WithValue(ctx, core.LamassuContextKeySource, eventSource)

	payload := map[string]any{"person": map[string]any{"name": "James", "age": "30"}}

	event := helpers.BuildCloudEvent(ctx, payload)

	err = alertsTest.Service.HandleEvent(context.TODO(), &services.HandleEventInput{Event: event})
	if err != nil {
		t.Fatalf("could not handle event: %s", err)
	}
	outChannelMock.AssertNotCalled(t, "SendNotification", mock.Anything, mock.Anything, mock.Anything)

	payload = map[string]any{"person": map[string]any{"name": "John", "age": "30"}}
	ctx = context.Background()
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, eventType)
	ctx = context.WithValue(ctx, core.LamassuContextKeySource, eventSource)
	event = helpers.BuildCloudEvent(ctx, payload)

	err = alertsTest.Service.HandleEvent(context.TODO(), &services.HandleEventInput{Event: event})
	if err != nil {
		t.Fatalf("could not handle event: %s", err)
	}

	mock.AssertExpectationsForObjects(t, outChannelMock)
}

func TestSubscriptionWithJavascriptFilter(t *testing.T) {

	outChannelMock := new(MockOutputService)

	outChannelMock.On("SendNotification", mock.Anything, mock.Anything, mock.Anything).Return(nil)

	setupMockOutputChannel(outChannelMock)

	err := serverTest.BeforeEach()
	if err != nil {
		t.Fatalf("BeforeEach failed: %s", err)
	}

	alertsTest := serverTest.Alerts

	alertsTest.Service.Subscribe(context.TODO(),
		&services.SubscribeInput{
			UserID:    "user1",
			EventType: models.EventCreateCAKey,
			Channel: models.Channel{
				Type: models.ChannelType("MOCK"),
			},
			Conditions: []models.SubscriptionCondition{
				{
					Condition: "function(event) { return event.data.person.name === 'John'; }",
					Type:      models.Javascript,
				},
			},
		},
	)

	eventType := models.EventCreateCAKey
	eventSource := "test://source"
	ctx := context.Background()
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, eventType)
	ctx = context.WithValue(ctx, core.LamassuContextKeySource, eventSource)

	payload := map[string]any{"person": map[string]any{"name": "James", "age": "30"}}
	event := helpers.BuildCloudEvent(ctx, payload)

	err = alertsTest.Service.HandleEvent(context.TODO(), &services.HandleEventInput{Event: event})
	if err != nil {
		t.Fatalf("could not handle event: %s", err)
	}
	outChannelMock.AssertNotCalled(t, "SendNotification", mock.Anything, mock.Anything, mock.Anything)

	ctx = context.Background()
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, eventType)
	ctx = context.WithValue(ctx, core.LamassuContextKeySource, eventSource)

	payload = map[string]any{"person": map[string]any{"name": "John", "age": "30"}}
	event = helpers.BuildCloudEvent(ctx, payload)

	err = alertsTest.Service.HandleEvent(context.TODO(), &services.HandleEventInput{Event: event})
	if err != nil {
		t.Fatalf("could not handle event: %s", err)
	}

	mock.AssertExpectationsForObjects(t, outChannelMock)
}

func TestSubscriptionWithJSONSchemaFilter(t *testing.T) {

	outChannelMock := new(MockOutputService)

	outChannelMock.On("SendNotification", mock.Anything, mock.Anything, mock.Anything).Return(nil)

	setupMockOutputChannel(outChannelMock)

	err := serverTest.BeforeEach()

	alertsTest := serverTest.Alerts

	schema := `{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "properties": {
    "data": {
      "type": "object",
      "properties": {
        "person": {
          "type": "object",
          "properties": {
            "name": {
              "const": "John"
            }
          },
          "required": [
            "name"
          ]
        }
      }
    }
  }
}`

	alertsTest.Service.Subscribe(context.TODO(),
		&services.SubscribeInput{
			UserID:    "user1",
			EventType: models.EventCreateCAKey,
			Channel: models.Channel{
				Type: models.ChannelType("MOCK"),
			},
			Conditions: []models.SubscriptionCondition{
				{
					Condition: schema,
					Type:      models.JSONSchema,
				},
			},
		},
	)

	eventType := models.EventCreateCAKey
	eventSource := "test://source"
	payload := map[string]any{"person": map[string]any{"name": "James", "age": "30"}}

	ctx := context.Background()
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, eventType)
	ctx = context.WithValue(ctx, core.LamassuContextKeySource, eventSource)
	event := helpers.BuildCloudEvent(ctx, payload)

	err = alertsTest.Service.HandleEvent(context.TODO(), &services.HandleEventInput{Event: event})
	if err != nil {
		t.Fatalf("could not handle event: %s", err)
	}
	outChannelMock.AssertNotCalled(t, "SendNotification", mock.Anything, mock.Anything, mock.Anything)

	payload = map[string]any{"person": map[string]any{"name": "John", "age": "30"}}
	ctx = context.Background()
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, eventType)
	ctx = context.WithValue(ctx, core.LamassuContextKeySource, eventSource)
	event = helpers.BuildCloudEvent(ctx, payload)

	err = alertsTest.Service.HandleEvent(context.TODO(), &services.HandleEventInput{Event: event})
	if err != nil {
		t.Fatalf("could not handle event: %s", err)
	}

	mock.AssertExpectationsForObjects(t, outChannelMock)
}

func TestSubscriptionWithWebhookOutput(t *testing.T) {
	err := serverTest.BeforeEach()
	if err != nil {
		t.Fatalf("BeforeEach failed: %s", err)
	}

	alertsTest := serverTest.Alerts

	router, url, cleanup, err := tests.StartWebhookServer()
	if err != nil {
		t.Fatalf("could not start webhook server: %s", err)
	}

	defer cleanup()

	isWebhookCalledPost := false
	isWebhookCalledPut := false
	isTeamsCalledPost := false

	router.POST("/notify", func(c *gin.Context) {
		isWebhookCalledPost = true
		c.JSON(200, gin.H{"message": "ok"})
	})

	router.POST("/teams", func(c *gin.Context) {
		isTeamsCalledPost = true
		c.JSON(200, gin.H{"message": "ok"})
	})

	router.PUT("/notify", func(c *gin.Context) {
		isWebhookCalledPut = true
		c.JSON(200, gin.H{"message": "ok"})
	})

	alertsTest.Service.Subscribe(context.TODO(),
		&services.SubscribeInput{
			UserID:    "user1",
			EventType: models.EventCreateCAKey,
			Channel: models.Channel{
				Type: models.ChannelTypeWebhook,
				Name: "webhook",
				Config: models.WebhookChannelConfig{
					WebhookURL:    url + "/notify",
					WebhookMethod: "POST",
				},
			},
		},
	)

	alertsTest.Service.Subscribe(context.TODO(),
		&services.SubscribeInput{
			UserID:    "user2",
			EventType: models.EventCreateCAKey,
			Channel: models.Channel{
				Type: models.ChannelTypeMSTeams,
				Name: "teams",
				Config: models.MSTeamsChannelConfig{
					WebhookURL: url + "/teams",
				},
			},
		},
	)

	alertsTest.Service.Subscribe(context.TODO(),
		&services.SubscribeInput{
			UserID:    "user1",
			EventType: models.EventCreateCertificateKey,
			Channel: models.Channel{
				Type: models.ChannelTypeWebhook,
				Name: "webhook",
				Config: models.WebhookChannelConfig{
					WebhookURL:    url + "/notify",
					WebhookMethod: "PUT",
				},
			},
		},
	)

	eventType := models.EventCreateCAKey
	eventSource := "test://source"
	payload := map[string]any{"person": map[string]any{"name": "James", "age": "30"}}

	ctx := context.Background()
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, eventType)
	ctx = context.WithValue(ctx, core.LamassuContextKeySource, eventSource)

	event := helpers.BuildCloudEvent(ctx, payload)

	err = alertsTest.Service.HandleEvent(context.TODO(), &services.HandleEventInput{Event: event})
	if err != nil {
		t.Fatalf("could not handle event: %s", err)
	}

	assert.True(t, isWebhookCalledPost, "POST webhook should be called")
	assert.True(t, isTeamsCalledPost, "POST teams webhook should be called")
	assert.False(t, isWebhookCalledPut, "PUT webhook should not be called")

	isWebhookCalledPost = false
	isTeamsCalledPost = false

	ctx = context.Background()
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, models.EventCreateCertificateKey)
	ctx = context.WithValue(ctx, core.LamassuContextKeySource, eventSource)

	event = helpers.BuildCloudEvent(ctx, payload)
	err = alertsTest.Service.HandleEvent(context.TODO(), &services.HandleEventInput{Event: event})
	if err != nil {
		t.Fatalf("could not handle event: %s", err)
	}

	assert.False(t, isWebhookCalledPost, "POST webhook should not be called")
	assert.False(t, isTeamsCalledPost, "POST teams webhook should not be called")
	assert.True(t, isWebhookCalledPut, "PUT webhook should not be called")
}

func TestSubscriptionWithSMPTOutput(t *testing.T) {

	// Start SMTP server using go-smtp-mock
	server := smtpmock.New(smtpmock.ConfigurationAttr{
		LogToStdout:       true,
		LogServerActivity: true,
	})
	if err := server.Start(); err != nil {
		t.Fatalf("could not start smtp server: %s", err)
	}
	defer server.Stop()

	hostAddress, portNumber := "127.0.0.1", server.PortNumber()

	smtpServer := &config.SMTPServer{
		From:     "alerts@lamassu.io",
		Host:     hostAddress,
		Port:     portNumber,
		Username: "lamassu",
		Password: "",
		SSL:      false,
		Insecure: true,
	}

	serverTest, err := tests.TestServiceBuilder{}.WithDatabase("ca", "alerts", "kms").WithSmtp(smtpServer).WithService(tests.ALERTS).Build(t)
	if err != nil {
		t.Fatalf("could not create test service: %s", err)
	}
	alertsTest := serverTest.Alerts

	alertsTest.Service.Subscribe(context.TODO(),
		&services.SubscribeInput{
			UserID:    "user1",
			EventType: models.EventCreateCAKey,
			Channel: models.Channel{
				Type: models.ChannelTypeEmail,
				Name: "smtp",
				Config: models.EmailConfig{
					Email: "user1@lamassu.io",
				},
			},
		},
	)

	eventType := models.EventCreateCAKey
	eventSource := "test://source"
	payload := map[string]any{"person": map[string]any{"name": "James", "age": "30"}}

	ctx := context.Background()
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, eventType)
	ctx = context.WithValue(ctx, core.LamassuContextKeySource, eventSource)

	event := helpers.BuildCloudEvent(ctx, payload)

	err = alertsTest.Service.HandleEvent(context.TODO(), &services.HandleEventInput{Event: event})
	if err != nil {
		t.Fatalf("could not handle event: %s", err)
	}

	messages := server.MessagesAndPurge()
	assert.Equal(t, 1, len(messages), "should have 1 messages")

	eventType = models.EventBindDeviceIdentityKey
	ctx = context.Background()
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, eventType)
	ctx = context.WithValue(ctx, core.LamassuContextKeySource, eventSource)

	event = helpers.BuildCloudEvent(ctx, payload)

	err = alertsTest.Service.HandleEvent(context.TODO(), &services.HandleEventInput{Event: event})
	if err != nil {
		t.Fatalf("could not handle event: %s", err)
	}
	messages = server.MessagesAndPurge()
	assert.Equal(t, 0, len(messages), "should have 0 messages")
}

func TestSubscribeRejectsInvalidChannelHTTPClient(t *testing.T) {
	err := serverTest.BeforeEach()
	if err != nil {
		t.Fatalf("BeforeEach failed: %s", err)
	}

	alertsTest := serverTest.Alerts
	input := &services.SubscribeInput{
		UserID:    "user1",
		EventType: models.EventCreateCAKey,
		Channel: models.Channel{
			Type: models.ChannelTypeWebhook,
			Name: "webhook",
			Config: map[string]any{
				"webhook_url": "https://localhost:8080/hook",
				"http_client": map[string]any{"auth_mode": "mtls"},
			},
		},
	}

	_, err = alertsTest.Service.Subscribe(context.TODO(), input)
	assert.ErrorIs(t, err, errs.ErrValidateBadRequest)
	assert.ErrorContains(t, err, "mtls_options.cert_content")

	body, err := json.Marshal(map[string]any{"event_type": input.EventType, "channel": input.Channel})
	if err != nil {
		t.Fatalf("could not encode subscribe body: %s", err)
	}
	res, err := tests.NewTestHTTPClient().Post(fmt.Sprintf("http://127.0.0.1:%d/v1/user/user1/subscribe", alertsTest.Port), "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("could not call subscribe endpoint: %s", err)
	}
	res.Body.Close()
	assert.Equal(t, http.StatusBadRequest, res.StatusCode)

	subscriptions, err := alertsTest.Service.GetUserSubscriptions(context.TODO(), &services.GetUserSubscriptionsInput{UserID: "user1"})
	if err != nil {
		t.Fatalf("could not get subscriptions for user1: %s", err)
	}
	assert.Empty(t, subscriptions, "invalid subscriptions must not be stored")
}
