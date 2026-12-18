// SPDX-License-Identifier: LicenseRef-Lamassu-Enterprise

package oracle

import (
	"context"
	"errors"
	"fmt"
	"regexp"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	oracleerrors "github.com/oracle/go-oracledb/v26/oracle/errors"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const kmsTableName = "kms_keys"

type kmsStore struct{ db *gorm.DB }

var _ storage.KMSKeysRepo = (*kmsStore)(nil)

var kmsFilterFields = map[string]struct{}{
	"id": {}, "digest": {}, "key_id": {}, "engine_id": {}, "name": {}, "aliases": {}, "has_private_key": {},
	"algorithm": {}, "size": {}, "public_key": {}, "creation_ts": {}, "tags": {}, "metadata": {},
}

func (s *kmsStore) Count(ctx context.Context) (int, error) {
	var count int64
	if err := s.db.WithContext(ctx).Table(kmsTableName).Count(&count).Error; err != nil {
		return -1, err
	}
	return int(count), nil
}

func (s *kmsStore) CountWithFilters(ctx context.Context, params *resources.QueryParameters) (int, error) {
	return s.countFiltered(ctx, nil, params)
}

func (s *kmsStore) CountByEngineWithFilters(ctx context.Context, engineID string, params *resources.QueryParameters) (int, error) {
	return s.countFiltered(ctx, &engineID, params)
}

func (s *kmsStore) countFiltered(ctx context.Context, engineID *string, params *resources.QueryParameters) (int, error) {
	tx := s.db.WithContext(ctx).Table(kmsTableName)
	if engineID != nil {
		tx = tx.Where("engine_id = ?", *engineID)
	}
	if params != nil {
		var err error
		tx, err = applyFilters(tx, params.Filters, kmsFilterFields)
		if err != nil {
			return -1, err
		}
	}
	var count int64
	if err := tx.Count(&count).Error; err != nil {
		return -1, err
	}
	return int(count), nil
}

var kmsSortFields = map[string]struct{}{
	"id": {}, "digest": {}, "key_id": {}, "engine_id": {}, "name": {}, "has_private_key": {}, "algorithm": {}, "size": {}, "creation_ts": {}, "metadata": {},
}

func (s *kmsStore) SelectAll(ctx context.Context, req storage.StorageListRequest[models.Key]) (string, error) {
	return listRows(s.db.WithContext(ctx).Table(kmsTableName), req, kmsFilterFields, kmsSortFields, nil, nil,
		[]string{"key_id", "engine_id"}, func(key models.Key) []any { return []any{key.KeyID, key.EngineID} })
}

func (s *kmsStore) SelectExistsByKeyID(ctx context.Context, keyID, engineID string) (bool, *models.Key, error) {
	var key models.Key
	tx := s.db.WithContext(ctx).Table(kmsTableName).Where("key_id = ? AND engine_id = ?", keyID, engineID).Limit(1).Find(&key)
	if tx.Error != nil {
		return false, nil, tx.Error
	}
	if tx.RowsAffected == 0 {
		return false, nil, nil
	}
	return true, &key, nil
}

func (s *kmsStore) SelectByKeyID(ctx context.Context, keyID string) ([]*models.Key, error) {
	var keys []*models.Key
	err := s.db.WithContext(ctx).Table(kmsTableName).Where("key_id = ?", keyID).Order("engine_id").Find(&keys).Error
	return keys, err
}

func (s *kmsStore) SelectExistsByAlias(ctx context.Context, alias string) (bool, *models.Key, error) {
	var key models.Key
	tx := s.db.WithContext(ctx).Table(kmsTableName).Where(jsonArrayContains{column: clause.Column{Table: clause.CurrentTable, Name: "aliases"}, value: alias}).Limit(1).Find(&key)
	if tx.Error != nil {
		return false, nil, tx.Error
	}
	if tx.RowsAffected == 0 {
		return false, nil, nil
	}
	return true, &key, nil
}

// Insert stores the key under the digest of its public key, which it derives when the caller has not set it: within
// an engine a public key is stored once, so a second copy under another name is rejected. The database assigns the
// id, so the stored row is read back and returned.
func (s *kmsStore) Insert(ctx context.Context, key *models.Key) (*models.Key, error) {
	persisted := *key
	if persisted.Digest == "" {
		digest, err := chelpers.StoredPublicKeyDigest(persisted.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("cannot store key %s: %w", persisted.KeyID, err)
		}
		persisted.Digest = digest
	}
	if err := s.db.WithContext(ctx).Table(kmsTableName).Create(&persisted).Error; err != nil {
		if errors.Is(err, gorm.ErrDuplicatedKey) {
			// another import of the same key, or of another key under the same name, got there first
			return nil, fmt.Errorf("%w: key %s of engine %s", errs.ErrKeyAlreadyExists, persisted.KeyID, persisted.EngineID)
		}
		return nil, err
	}
	exists, stored, err := s.SelectExistsByKeyID(ctx, persisted.KeyID, persisted.EngineID)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, fmt.Errorf("%w: key %s of engine %s was not stored", errs.ErrKeyNotFound, persisted.KeyID, persisted.EngineID)
	}
	return stored, nil
}

// Update writes every column, zero values included, except the id and the digest, fixed when the key is stored, and
// the key_id and engine_id that name the row.
func (s *kmsStore) Update(ctx context.Context, key *models.Key) (*models.Key, error) {
	persisted := *key
	tx := s.db.WithContext(ctx).Table(kmsTableName).Where("key_id = ? AND engine_id = ?", key.KeyID, key.EngineID).
		Select("*").Omit("id", "digest", "key_id", "engine_id").Updates(&persisted)
	if tx.Error != nil {
		return nil, tx.Error
	}
	if tx.RowsAffected != 1 {
		return nil, gorm.ErrRecordNotFound
	}
	return key, nil
}

var certKeyConstraint = regexp.MustCompile(`(?i)\([^)]*\blamassu_cert_key_fk\)`)

func keyDeleteError(err error) error {
	var sqlErr oracleerrors.SQLError
	if errors.As(err, &sqlErr) && sqlErr.ErrorCode() == "ORA-02292" &&
		(certKeyConstraint.MatchString(sqlErr.Error()) || crlSettingsSignerKeyFK.MatchString(sqlErr.Error())) {
		return errs.ErrKeyInUse
	}
	return err
}

func (s *kmsStore) Delete(ctx context.Context, keyID, engineID string) error {
	tx := s.db.WithContext(ctx).Table(kmsTableName).Where("key_id = ? AND engine_id = ?", keyID, engineID).Delete(&models.Key{})
	if tx.Error != nil {
		return keyDeleteError(tx.Error)
	}
	if tx.RowsAffected != 1 {
		return gorm.ErrRecordNotFound
	}
	return nil
}

func (s *kmsStore) DeleteWith(ctx context.Context, keyID, engineID string, fn func() error) error {
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		res := tx.Table(kmsTableName).Where("key_id = ? AND engine_id = ?", keyID, engineID).Delete(&models.Key{})
		if res.Error != nil {
			return keyDeleteError(res.Error)
		}
		if res.RowsAffected != 1 {
			return errs.ErrKeyNotFound
		}
		return fn()
	})
}

func (s *kmsStore) RenameKey(ctx context.Context, engineID, oldKeyID, newKeyID string, fn func() error) (bool, error) {
	return renameKey(ctx, s.db, engineID, oldKeyID, newKeyID, fn)
}
