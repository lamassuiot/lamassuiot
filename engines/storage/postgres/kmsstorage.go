package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	"github.com/sirupsen/logrus"
	"gorm.io/gorm"
)

// The KMS reads keys from kms_keys_view and writes the KMIP managed object tables (C2).
const (
	// kmsReadTable reads the REST rows aliased to the table of the authz kms_key entity (managed_objects, read through
	// its view_tables entry), so that the authz GORM plugin scopes these reads as it does certificates_view.
	kmsReadTable = "kms_keys_view AS managed_objects"

	attributeAlternativeName = "Alternative Name"
	attributeObjectGroup     = "Object Group"

	usageMaskPrivate = 0x1 | 0x1000 | 0x2000 // Sign | Certificate Sign | CRL Sign
	usageMaskPublic  = 0x2                   // Verify
)

type PostgresKMSStore struct {
	db      *gorm.DB
	querier *DBQuerier[models.Key]
}

func NewKMSPostgresRepository(log *logrus.Entry, db *gorm.DB) (storage.KMSKeysRepo, error) {
	querier, err := TableQuery(log, db, kmsReadTable, "id", models.Key{})
	if err != nil {
		return nil, err
	}
	return &PostgresKMSStore{db: db, querier: querier}, nil
}

func (db *PostgresKMSStore) Count(ctx context.Context) (int, error) {
	return db.querier.Count(ctx, []GormExtraOps{})
}

func (db *PostgresKMSStore) CountWithFilters(ctx context.Context, queryParams *resources.QueryParameters) (int, error) {
	if queryParams == nil {
		return db.Count(ctx)
	}
	return db.querier.CountFiltered(ctx, queryParams.Filters, []GormExtraOps{})
}

func (db *PostgresKMSStore) CountByEngineWithFilters(ctx context.Context, engineID string, queryParams *resources.QueryParameters) (int, error) {
	opts := []GormExtraOps{{Query: "engine_id = ?", AdditionalWhere: []any{engineID}}}
	if queryParams == nil {
		return db.querier.Count(ctx, opts)
	}
	return db.querier.CountFiltered(ctx, queryParams.Filters, opts)
}

func (db *PostgresKMSStore) SelectAll(ctx context.Context, req storage.StorageListRequest[models.Key]) (string, error) {
	return db.querier.SelectAll(ctx, req.QueryParams, []GormExtraOps{}, req.ExhaustiveRun, req.ApplyFunc)
}

func (db *PostgresKMSStore) selectOne(ctx context.Context, query string, args ...any) (bool, *models.Key, error) {
	var elem models.Key
	tx := db.querier.Table(kmsReadTable).WithContext(ctx).Where(query, args...).Limit(1).Find(&elem)
	if tx.Error != nil {
		return false, nil, tx.Error
	}
	if tx.RowsAffected == 0 {
		return false, nil, nil
	}
	return true, &elem, nil
}

func (db *PostgresKMSStore) selectMany(ctx context.Context, query string, args ...any) ([]*models.Key, error) {
	var keys []*models.Key
	tx := db.querier.Table(kmsReadTable).WithContext(ctx).Where(query, args...).Order("engine_id NULLS LAST, id").Find(&keys)
	if tx.Error != nil {
		return nil, tx.Error
	}
	return keys, nil
}

func (db *PostgresKMSStore) SelectExistsByID(ctx context.Context, id string) (bool, *models.Key, error) {
	// ids are stored in lowercase, so an id in any other case is the same id
	return db.selectOne(ctx, "id = ?", strings.ToLower(id))
}

func (db *PostgresKMSStore) SelectByDigest(ctx context.Context, digest string) ([]*models.Key, error) {
	return db.selectMany(ctx, "digest = ?", digest)
}

func (db *PostgresKMSStore) SelectByAlias(ctx context.Context, alias string) ([]*models.Key, error) {
	return db.selectMany(ctx, "aliases @> ?::jsonb", jsonStringArray(alias))
}

func (db *PostgresKMSStore) SelectByLegacyID(ctx context.Context, engineID, keyID string) (bool, *models.Key, error) {
	// the legacy entry names the private object of a pair, or a public-only object that a re-imported private key may
	// since have completed into a pair (then it is the public half of the row)
	return db.selectOne(ctx, `id = (SELECT object_id FROM legacy_key_ids WHERE engine_id = ? AND key_id = ?)
		OR public_key_id = (SELECT object_id FROM legacy_key_ids WHERE engine_id = ? AND key_id = ?)`,
		engineID, keyID, engineID, keyID)
}

func (db *PostgresKMSStore) SelectByEngineKeyID(ctx context.Context, engineID, engineKeyID string) (bool, *models.Key, error) {
	return db.selectOne(ctx, "engine_id = ? AND engine_key_id = ?", engineID, engineKeyID)
}

func (db *PostgresKMSStore) SelectExistsByName(ctx context.Context, name string) (bool, *models.Key, error) {
	return db.selectOne(ctx, "name = ?", name)
}

// writeTx runs fn in a database/sql transaction: writes go through it so that a constraint violation keeps the name of
// the constraint (gorm translates errors and loses it).
func (db *PostgresKMSStore) writeTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	sqlDB, err := db.db.DB()
	if err != nil {
		return err
	}
	tx, err := sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// kmsWriteError maps the constraint violations of the managed object tables to the KMS errors.
func kmsWriteError(err error) error {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return err
	}
	switch {
	case pgErr.Code == "23505" && pgErr.ConstraintName == "managed_objects_name_key":
		return fmt.Errorf("%w: %s", errs.ErrKeyNameExists, pgErr.Detail)
	case pgErr.Code == "23505":
		return fmt.Errorf("%w: %s", errs.ErrKeyAlreadyExists, pgErr.Detail)
	case pgErr.Code == "23503":
		return fmt.Errorf("%w: %s", errs.ErrKeyInUse, pgErr.Detail)
	}
	return err
}

func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func insertObject(ctx context.Context, tx *sql.Tx, id, objectType string, engineID, engineKeyID, name any, mask int,
	extractable, neverExtractable bool, key *models.Key, metadata map[string]any) error {
	meta, err := json.Marshal(metadata)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO managed_objects (id, object_type, engine_id, engine_key_id, state,
		cryptographic_algorithm, cryptographic_length, cryptographic_usage_mask, name, digest, sensitive, extractable,
		never_extractable, always_sensitive, initial_date, activation_date, last_change_date, original_creation_date, metadata)
		VALUES ($1, $2, $3, $4, 'Active', $5, $6, $7, $8, $9, false, $10, $11, false, $12, $12, $12, $12, $13::jsonb)`,
		id, objectType, engineID, engineKeyID, key.Algorithm, key.Size, mask, name, key.Digest, extractable, neverExtractable,
		key.CreationTS, string(meta))
	return err
}

func writeAttributes(ctx context.Context, tx *sql.Tx, objectID string, aliases, tags []string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM object_attributes WHERE object_id = $1 AND attribute_name IN ($2, $3)`,
		objectID, attributeAlternativeName, attributeObjectGroup); err != nil {
		return err
	}
	for i, alias := range aliases {
		value, _ := json.Marshal(map[string]string{"value": alias, "type": "UninterpretedTextString"})
		if _, err := tx.ExecContext(ctx, `INSERT INTO object_attributes (object_id, attribute_name, attribute_index, attribute_value)
			VALUES ($1, $2, $3, $4::jsonb)`, objectID, attributeAlternativeName, i, string(value)); err != nil {
			return err
		}
	}
	for i, tag := range tags {
		value, _ := json.Marshal(tag)
		if _, err := tx.ExecContext(ctx, `INSERT INTO object_attributes (object_id, attribute_name, attribute_index, attribute_value)
			VALUES ($1, $2, $3, $4::jsonb)`, objectID, attributeObjectGroup, i, string(value)); err != nil {
			return err
		}
	}
	return nil
}

func (db *PostgresKMSStore) Insert(ctx context.Context, key *models.Key) (*models.Key, error) {
	if key.Digest == "" {
		digest, err := chelpers.StoredPublicKeyDigest(key.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("cannot store key %s: %w", key.ID, err)
		}
		key.Digest = digest
	}
	if key.ID == "" {
		key.ID = uuid.NewString()
	}
	key.ID = strings.ToLower(key.ID)
	if !key.HasPrivateKey {
		key.PublicKeyID = key.ID
	} else if key.PublicKeyID == "" {
		key.PublicKeyID = uuid.NewString()
	}
	metadata := key.Metadata
	if metadata == nil {
		metadata = map[string]any{}
	}

	err := db.writeTx(ctx, func(tx *sql.Tx) error {
		if key.HasPrivateKey {
			if err := insertObject(ctx, tx, key.ID, "PrivateKey", nullString(key.EngineID), nullString(key.EngineKeyID),
				nullString(key.Name), usageMaskPrivate, false, true, key, metadata); err != nil {
				return err
			}
			if err := insertObject(ctx, tx, key.PublicKeyID, "PublicKey", nil, nil, nil, usageMaskPublic, true, false, key, map[string]any{}); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO object_links (object_id, link_type, linked_object_id)
				VALUES ($1, 'PublicKeyLink', $2), ($2, 'PrivateKeyLink', $1)`, key.ID, key.PublicKeyID); err != nil {
				return err
			}
		} else if err := insertObject(ctx, tx, key.ID, "PublicKey", nil, nil, nullString(key.Name), usageMaskPublic, true, false, key, metadata); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO public_keys (object_id, key_format_type, key_value) VALUES ($1, 'X_509', $2)`,
			key.PublicKeyID, key.PublicKey); err != nil {
			return err
		}
		return writeAttributes(ctx, tx, key.ID, key.Aliases, key.Tags)
	})
	if err != nil {
		return nil, kmsWriteError(err)
	}
	return db.reread(ctx, key.ID)
}

func (db *PostgresKMSStore) reread(ctx context.Context, id string) (*models.Key, error) {
	found, stored, err := db.SelectExistsByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("%w: %s", errs.ErrKeyNotFound, id)
	}
	return stored, nil
}

func (db *PostgresKMSStore) CompletePair(ctx context.Context, publicKeyID string, private *models.Key) (*models.Key, error) {
	if private.ID == "" {
		private.ID = uuid.NewString()
	}
	private.ID = strings.ToLower(private.ID)

	err := db.writeTx(ctx, func(tx *sql.Tx) error {
		var name sql.NullString
		var metadata string
		// The private object describes the same key material as the public one: its algorithm, length and digest are
		// taken from it, not from the caller.
		material := *private
		err := tx.QueryRowContext(ctx, `SELECT o.name, o.metadata::text, o.cryptographic_algorithm, o.cryptographic_length, o.digest
			FROM managed_objects o
			WHERE o.id = $1 AND o.object_type = 'PublicKey'
			  AND NOT EXISTS (SELECT 1 FROM object_links l WHERE l.object_id = o.id AND l.link_type = 'PrivateKeyLink')
			FOR UPDATE`, publicKeyID).Scan(&name, &metadata, &material.Algorithm, &material.Size, &material.Digest)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: no public-only key %s", errs.ErrKeyNotFound, publicKeyID)
		}
		if err != nil {
			return err
		}
		var meta map[string]any
		if err := json.Unmarshal([]byte(metadata), &meta); err != nil {
			return err
		}
		if material.CreationTS.IsZero() {
			material.CreationTS = time.Now()
		}
		if err := insertObject(ctx, tx, private.ID, "PrivateKey", nullString(private.EngineID), nullString(private.EngineKeyID),
			nil, usageMaskPrivate, false, true, &material, meta); err != nil {
			return err
		}
		// the name moves to the private object: free it on the public one first, as names are unique
		finalName := nullString(private.Name)
		if name.Valid {
			finalName = name.String
		}
		if _, err := tx.ExecContext(ctx, `UPDATE managed_objects SET name = NULL, metadata = '{}'::jsonb WHERE id = $1`, publicKeyID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE managed_objects SET name = $2 WHERE id = $1`, private.ID, finalName); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE object_attributes SET object_id = $2 WHERE object_id = $1`, publicKeyID, private.ID); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO object_links (object_id, link_type, linked_object_id)
			VALUES ($1, 'PublicKeyLink', $2), ($2, 'PrivateKeyLink', $1)`, private.ID, publicKeyID)
		return err
	})
	if err != nil {
		return nil, kmsWriteError(err)
	}
	return db.reread(ctx, private.ID)
}

func (db *PostgresKMSStore) Update(ctx context.Context, key *models.Key) (*models.Key, error) {
	metadata, err := json.Marshal(key.Metadata)
	if err != nil {
		return nil, err
	}
	if key.Metadata == nil {
		metadata = []byte("{}")
	}
	id := strings.ToLower(key.ID)
	err = db.writeTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE managed_objects SET name = $2, metadata = $3::jsonb, last_change_date = now()
			WHERE id = $1`, id, nullString(key.Name), string(metadata))
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return fmt.Errorf("%w: %s", errs.ErrKeyNotFound, id)
		}
		return writeAttributes(ctx, tx, id, key.Aliases, key.Tags)
	})
	if err != nil {
		return nil, kmsWriteError(err)
	}
	return db.reread(ctx, id)
}

func (db *PostgresKMSStore) DeleteWith(ctx context.Context, id string, fn func() error) error {
	id = strings.ToLower(id)
	err := db.writeTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM managed_objects WHERE id = $1
			OR id IN (SELECT linked_object_id FROM object_links WHERE object_id = $1 AND link_type = 'PublicKeyLink')`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return fmt.Errorf("%w: %s", errs.ErrKeyNotFound, id)
		}
		return fn()
	})
	return kmsWriteError(err)
}
