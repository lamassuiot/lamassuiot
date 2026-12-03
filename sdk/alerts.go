package sdk

import (
	"context"
	"fmt"
	"net/http"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
)

type httpAlertsClient struct {
	restClient
}

func (cli *httpAlertsClient) GetLatestEventsPerEventType(ctx context.Context, input *services.GetLatestEventsPerEventTypeInput) (string, error) {
	path := "/v1/events/latest"
	if input == nil {
		input = &services.GetLatestEventsPerEventTypeInput{}
	}
	if input.ApplyFunc == nil {
		input.ApplyFunc = func(models.AlertLatestEvent) {}
	}

	return cli.iterGet[models.AlertLatestEvent, *resources.GetAlertsResponse](
		ctx,
		path,
		input.ExhaustiveRun,
		input.QueryParameters,
		input.ApplyFunc,
		map[int][]error{},
	)
}

func (cli *httpAlertsClient) GetUserSubscriptions(ctx context.Context, input *services.GetUserSubscriptionsInput) ([]*models.Subscription, error) {
	path := fmt.Sprintf("/v1/user/%s/subscriptions", input.UserID)
	return cli.get[[]*models.Subscription](ctx, path, nil, map[int][]error{})
}

func (cli *httpAlertsClient) Subscribe(ctx context.Context, input *services.SubscribeInput) ([]*models.Subscription, error) {
	path := fmt.Sprintf("/v1/user/%s/subscribe", input.UserID)
	body := resources.SubscribeBody{
		EventType:  input.EventType,
		Conditions: input.Conditions,
		Channel:    input.Channel,
	}
	return cli.post[[]*models.Subscription](ctx, path, body, map[int][]error{
		400: {errs.ErrValidateBadRequest},
	})
}

func (cli *httpAlertsClient) Unsubscribe(ctx context.Context, input *services.UnsubscribeInput) ([]*models.Subscription, error) {
	path := fmt.Sprintf("/v1/user/%s/unsubscribe/%s", input.UserID, input.SubscriptionID)
	return cli.post[[]*models.Subscription](ctx, path, nil, map[int][]error{})
}

func (cli *httpAlertsClient) HandleEvent(ctx context.Context, input *services.HandleEventInput) error {
	panic("This method is not intended to be called on the client side")
}

func NewHttpAlertsClient(client *http.Client, url string) services.AlertsService {
	baseURL := url
	return &httpAlertsClient{
		httpClient: client,
		baseUrl:    baseURL,
	}
}
