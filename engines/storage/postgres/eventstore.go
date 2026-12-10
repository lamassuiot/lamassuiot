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

type PostgresEventsStore struct {
	db      *gorm.DB
	querier *DBQuerier[models.AlertLatestEvent]
}

func NewEventsPostgresRepository(logger *logrus.Entry, db *gorm.DB) (storage.EventRepository, error) {
	querier, err := TableQuery(logger, db, "events", "event_type", models.AlertLatestEvent{})
	if err != nil {
		return nil, err
	}

	return &PostgresEventsStore{
		db:      db,
		querier: (*DBQuerier[models.AlertLatestEvent])(querier),
	}, nil
}

func (db *PostgresEventsStore) InsertUpdateEvent(ctx context.Context, ev *models.AlertLatestEvent) (*models.AlertLatestEvent, error) {
	event, err := db.querier.Update(ctx, ev, string(ev.EventType))
	if err == nil {
		return event, nil
	}
	if err == gorm.ErrRecordNotFound {
		return db.querier.Insert(ctx, ev, string(ev.EventType))
	}
	return nil, err
}

func (db *PostgresEventsStore) GetLatestEventByEventType(ctx context.Context, eventType models.EventType) (bool, *models.AlertLatestEvent, error) {
	return db.querier.SelectExists(ctx, string(eventType), nil)
}

func (db *PostgresEventsStore) GetLatestEvents(ctx context.Context, req storage.StorageListRequest[models.AlertLatestEvent]) (string, error) {
	return db.querier.SelectAll(ctx, eventsQueryColumns(req.QueryParams), []GormExtraOps{}, req.ExhaustiveRun, req.ApplyFunc)
}

// eventColumns maps the API names of AlertLatestEvent (its json tags, used by
// resources.AlertFilterableFields) to the columns of the events table.
var eventColumns = map[string]string{
	"seen_at": "last_seen",
	"counter": "total_seen",
}

func eventColumn(field string) string {
	if col, ok := eventColumns[field]; ok {
		return col
	}
	return field
}

// eventsQueryColumns returns a copy of the query parameters whose filters and
// sort use column names. A bookmark already holds column names, as it is built
// from the translated parameters.
func eventsQueryColumns(qp *resources.QueryParameters) *resources.QueryParameters {
	if qp == nil {
		return nil
	}
	out := *qp
	out.Sort.SortField = eventColumn(qp.Sort.SortField)
	out.Filters = make([]resources.FilterOption, len(qp.Filters))
	for i, f := range qp.Filters {
		f.Field = eventColumn(f.Field)
		out.Filters[i] = f
	}
	return &out
}
