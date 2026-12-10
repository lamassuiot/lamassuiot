// SPDX-License-Identifier: AGPL-3.0-only

package postgres

import (
	"context"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	"github.com/sirupsen/logrus"
	"gorm.io/gorm"
)

type PostgresSubscriptionsStore struct {
	db      *gorm.DB
	querier *DBQuerier[models.Subscription]
}

func NewSubscriptionsPostgresRepository(logger *logrus.Entry, db *gorm.DB) (storage.SubscriptionsRepository, error) {
	querier, err := TableQuery(logger, db, "subscriptions", "id", models.Subscription{})
	if err != nil {
		return nil, err
	}

	return &PostgresSubscriptionsStore{
		db:      db,
		querier: (*DBQuerier[models.Subscription])(querier),
	}, nil
}

func (db *PostgresSubscriptionsStore) GetSubscriptions(ctx context.Context, userID string, exhaustiveRun bool, applyFunc func(models.Subscription), queryParams *resources.QueryParameters, extraOpts map[string]any) (string, error) {
	opts := []GormExtraOps{
		{Query: "user_id = ?", AdditionalWhere: []any{userID}},
	}
	return db.querier.SelectAll(ctx, queryParams, opts, exhaustiveRun, applyFunc)
}

func (db *PostgresSubscriptionsStore) Subscribe(ctx context.Context, sub *models.Subscription) (*models.Subscription, error) {
	return db.querier.Insert(ctx, sub, sub.ID)
}

func (db *PostgresSubscriptionsStore) Unsubscribe(ctx context.Context, subscriptionID string) error {
	return db.querier.Delete(ctx, subscriptionID)
}

func (db *PostgresSubscriptionsStore) GetSubscriptionsByEventType(ctx context.Context, eventType string, exhaustiveRun bool, applyFunc func(models.Subscription), queryParams *resources.QueryParameters, extraOpts map[string]any) (string, error) {
	opts := []GormExtraOps{
		{Query: "event_type = ?", AdditionalWhere: []any{eventType}},
	}
	return db.querier.SelectAll(ctx, queryParams, opts, exhaustiveRun, applyFunc)
}
