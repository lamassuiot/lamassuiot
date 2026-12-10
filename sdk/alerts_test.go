// SPDX-License-Identifier: AGPL-3.0-only

package sdk

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/require"
)

// SubscribeBody.conditions is a non-nullable array in the OpenAPI spec.
func TestAlertsSDKSubscribeSendsEmptyConditionsArray(t *testing.T) {
	var body map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[]`))
	}))
	defer server.Close()

	client := NewHttpAlertsClient(server.Client(), server.URL)
	_, err := client.Subscribe(context.Background(), &services.SubscribeInput{UserID: "u1", EventType: models.EventCreateCAKey})
	require.NoError(t, err)
	require.Equal(t, []any{}, body["conditions"])
}

func TestAlertsSDKMapsStatusCodesToErrors(t *testing.T) {
	calls := map[string]func(services.AlertsService) error{
		"GetUserSubscriptions": func(c services.AlertsService) error {
			_, err := c.GetUserSubscriptions(context.Background(), &services.GetUserSubscriptionsInput{UserID: "u1"})
			return err
		},
		"Unsubscribe": func(c services.AlertsService) error {
			_, err := c.Unsubscribe(context.Background(), &services.UnsubscribeInput{UserID: "u1", SubscriptionID: "s1"})
			return err
		},
	}
	cases := []struct {
		call   string
		status int
		want   error
	}{
		{"GetUserSubscriptions", http.StatusBadRequest, errs.ErrValidateBadRequest},
		{"Unsubscribe", http.StatusBadRequest, errs.ErrValidateBadRequest},
		{"Unsubscribe", http.StatusNotFound, errs.ErrSubscriptionNotFound},
	}
	for _, tc := range cases {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.status)
			_ = json.NewEncoder(w).Encode(map[string]string{"err": tc.want.Error()})
		}))
		err := calls[tc.call](NewHttpAlertsClient(server.Client(), server.URL))
		require.ErrorIs(t, err, tc.want, "%s status %d", tc.call, tc.status)
		server.Close()
	}
}
