// SPDX-License-Identifier: AGPL-3.0-only

package resources

import "github.com/lamassuiot/lamassuiot/v4/core/pkg/models"

type SubscribeBody struct {
	EventType  models.EventType               `json:"event_type"`
	Conditions []models.SubscriptionCondition `json:"conditions"`
	Channel    models.Channel                 `json:"channel"`
}
