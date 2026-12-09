package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
)

// querier is what reading an object needs: a *sql.DB, or a *sql.Tx to read under its locks.
type querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

const selectObjectSQL = `SELECT id, object_type, COALESCE(engine_id, ''), COALESCE(engine_key_id, ''), state,
	cryptographic_algorithm, cryptographic_length, cryptographic_usage_mask, COALESCE(name, ''), COALESCE(digest, ''),
	sensitive, always_sensitive, extractable, never_extractable, initial_date, activation_date, deactivation_date,
	destroy_date, compromise_occurrence_date, compromise_date, last_change_date, original_creation_date,
	revocation_reason::text, usage_limits::text
	FROM managed_objects WHERE id = $1`

func readObject(ctx context.Context, q querier, id string, forUpdate bool) (*models.ManagedObject, error) {
	query := selectObjectSQL
	if forUpdate {
		query += " FOR UPDATE"
	}
	var o models.ManagedObject
	var dates [8]sql.NullTime
	var reason, limits sql.NullString
	err := q.QueryRowContext(ctx, query, strings.ToLower(id)).Scan(&o.ID, &o.ObjectType, &o.EngineID, &o.EngineKeyID, &o.State,
		&o.Algorithm, &o.Length, &o.UsageMask, &o.Name, &o.Digest, &o.Sensitive, &o.AlwaysSensitive, &o.Extractable,
		&o.NeverExtractable, &dates[0], &dates[1], &dates[2], &dates[3], &dates[4], &dates[5], &dates[6], &dates[7],
		&reason, &limits)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	targets := []**time.Time{&o.InitialDate, &o.ActivationDate, &o.DeactivationDate, &o.DestroyDate,
		&o.CompromiseOccurrenceDate, &o.CompromiseDate, &o.LastChangeDate, &o.OriginalCreationDate}
	for i, d := range dates {
		if d.Valid {
			t := d.Time.UTC()
			*targets[i] = &t
		}
	}
	if reason.Valid {
		o.RevocationReason = &kmip.RevocationReason{}
		if err := json.Unmarshal([]byte(reason.String), o.RevocationReason); err != nil {
			return nil, fmt.Errorf("revocation reason of %s: %w", o.ID, err)
		}
	}
	if limits.Valid {
		o.UsageLimits = &kmip.UsageLimits{}
		if err := json.Unmarshal([]byte(limits.String), o.UsageLimits); err != nil {
			return nil, fmt.Errorf("usage limits of %s: %w", o.ID, err)
		}
	}

	rows, err := q.QueryContext(ctx, `SELECT link_type, linked_object_id FROM object_links WHERE object_id = $1
		ORDER BY link_type, linked_object_id`, o.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var l kmip.Link
		if err := rows.Scan(&l.Type, &l.LinkedObjectID); err != nil {
			return nil, err
		}
		o.Links = append(o.Links, l)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	var params sql.NullString
	err = q.QueryRowContext(ctx, `SELECT attribute_value::text FROM object_attributes
		WHERE object_id = $1 AND attribute_name = $2 AND attribute_index = 0`, o.ID, attributeCryptographicParameters).Scan(&params)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if params.Valid {
		o.CryptographicParameters = &kmip.CryptographicParameters{}
		if err := json.Unmarshal([]byte(params.String), o.CryptographicParameters); err != nil {
			return nil, fmt.Errorf("cryptographic parameters of %s: %w", o.ID, err)
		}
	}

	attrs, err := q.QueryContext(ctx, `SELECT attribute_name, COALESCE(attribute_value->>'value', attribute_value #>> '{}')
		FROM object_attributes WHERE object_id = $1 AND attribute_name IN ($2, $3) ORDER BY attribute_name, attribute_index`,
		o.ID, attributeAlternativeName, attributeObjectGroup)
	if err != nil {
		return nil, err
	}
	defer attrs.Close()
	for attrs.Next() {
		var name, value string
		if err := attrs.Scan(&name, &value); err != nil {
			return nil, err
		}
		if name == attributeAlternativeName {
			o.AlternativeNames = append(o.AlternativeNames, value)
		} else {
			o.ObjectGroups = append(o.ObjectGroups, value)
		}
	}
	return &o, attrs.Err()
}

func (db *PostgresKMSStore) SelectObject(ctx context.Context, id string) (bool, *models.ManagedObject, error) {
	sqlDB, err := db.db.WithContext(ctx).DB()
	if err != nil {
		return false, nil, err
	}
	o, err := readObject(ctx, sqlDB, id, false)
	if err != nil || o == nil {
		return false, nil, err
	}
	return true, o, nil
}

func (db *PostgresKMSStore) SelectExistsByObjectID(ctx context.Context, id string) (bool, *models.Key, error) {
	id = strings.ToLower(id)
	return db.selectOne(ctx, "id = ? OR public_key_id = ?", id, id)
}

func nullTime(t *time.Time) any {
	if t == nil {
		return nil
	}
	return *t
}

func nullJSON(v any, isNil bool) (any, error) {
	if isNil {
		return nil, nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return string(b), nil
}

func (db *PostgresKMSStore) UpdateState(ctx context.Context, changes []storage.StateChange, opts storage.UpdateStateOptions, fn func() error) error {
	ids := make([]string, len(changes))
	for i, c := range changes {
		ids[i] = strings.ToLower(c.Object.ID)
	}
	return db.writeTx(ctx, func(tx *sql.Tx) error {
		if opts.RefuseInUse {
			// Lock the objects of the key first (in id order, against deadlocks). A certificate or CRL settings row being
			// inserted holds a KEY SHARE lock on the object it references (its foreign key), which FOR UPDATE waits for:
			// once it commits, kms.key_in_use sees it, instead of the reference slipping past the guard (PR review F1).
			if _, err := tx.ExecContext(ctx, `SELECT id FROM managed_objects WHERE id = ANY (ARRAY(
				SELECT unnest($1::text[]) UNION SELECT linked_object_id FROM object_links WHERE object_id = ANY ($1::text[])))
				ORDER BY id FOR UPDATE`, ids); err != nil {
				return err
			}
			var holder sql.NullString
			err := tx.QueryRowContext(ctx, `SELECT kms.key_in_use(ARRAY(
				SELECT unnest($1::text[]) UNION SELECT linked_object_id FROM object_links WHERE object_id = ANY ($1::text[])))`,
				ids).Scan(&holder)
			if err != nil {
				return err
			}
			if holder.Valid {
				return fmt.Errorf("%w: %s still uses it", errs.ErrKeyInUse, holder.String)
			}
		}
		for i, c := range changes {
			o := c.Object
			reason, err := nullJSON(o.RevocationReason, o.RevocationReason == nil)
			if err != nil {
				return err
			}
			res, err := tx.ExecContext(ctx, `UPDATE managed_objects SET state = $3, activation_date = $4, deactivation_date = $5,
				destroy_date = $6, compromise_occurrence_date = $7, compromise_date = $8, last_change_date = $9,
				revocation_reason = $10::jsonb, cryptographic_usage_mask = cryptographic_usage_mask & $11
				WHERE id = $1 AND state = $2`,
				ids[i], c.From, o.State, nullTime(o.ActivationDate), nullTime(o.DeactivationDate), nullTime(o.DestroyDate),
				nullTime(o.CompromiseOccurrenceDate), nullTime(o.CompromiseDate), nullTime(o.LastChangeDate), reason, o.UsageMask)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n != 1 {
				return fmt.Errorf("%w: %s is no longer %s", errs.ErrKeyStateChanged, ids[i], c.From)
			}
		}
		if fn != nil {
			return fn()
		}
		return nil
	})
}

func (db *PostgresKMSStore) ConsumeUsage(ctx context.Context, id string, consume func(*models.ManagedObject) (*kmip.UsageLimits, error)) error {
	return db.writeTx(ctx, func(tx *sql.Tx) error {
		o, err := readObject(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if o == nil {
			return fmt.Errorf("%w: %s", errs.ErrKeyNotFound, id)
		}
		limits, err := consume(o)
		if err != nil {
			return err
		}
		value, err := nullJSON(limits, limits == nil)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE managed_objects SET usage_limits = $2::jsonb WHERE id = $1`, o.ID, value)
		return err
	})
}
