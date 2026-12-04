// SPDX-License-Identifier: LicenseRef-Lamassu-Enterprise

package oracle

import (
	"context"
	"fmt"
	"strings"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
)

// The lookups and writes of the key identity of RFC-008 (docs/internal-specs/rfc-008-kms-key-identity.md). They
// match the PostgreSQL store, which kms_identity_contract_test.go checks against.

// SelectExistsByID looks a key up by its id. Ids are stored in lowercase, so an id in any other case is the same id.
// An empty id is NULL in Oracle and matches nothing, as anything that is not an id does.
func (s *kmsStore) SelectExistsByID(ctx context.Context, id string) (bool, *models.Key, error) {
	var key models.Key
	tx := s.db.WithContext(ctx).Table(kmsTableName).Where("id = ?", strings.ToLower(id)).Limit(1).Find(&key)
	if tx.Error != nil {
		return false, nil, tx.Error
	}
	if tx.RowsAffected == 0 {
		return false, nil, nil
	}
	return true, &key, nil
}

// SelectByDigest returns every engine's copy of the key whose public key has the given digest.
func (s *kmsStore) SelectByDigest(ctx context.Context, digest string) ([]*models.Key, error) {
	var keys []*models.Key
	err := s.db.WithContext(ctx).Table(kmsTableName).Where("digest = ?", digest).Order("engine_id").Find(&keys).Error
	return keys, err
}

// RecordPrivateKey writes has_private_key and an empty name in one statement, rather than saving a copy of the row
// read earlier, which would put back the values of every column as they were then. Oracle stores an empty name as
// NULL, so a NULL name is the empty one.
func (s *kmsStore) RecordPrivateKey(ctx context.Context, keyID, engineID, name string) (*models.Key, error) {
	tx := s.db.WithContext(ctx).Exec(`UPDATE kms_keys SET has_private_key = 1,
		name = CASE WHEN name IS NULL THEN ? ELSE name END
		WHERE key_id = ? AND engine_id = ?`, name, keyID, engineID)
	if tx.Error != nil {
		return nil, tx.Error
	}
	if tx.RowsAffected != 1 {
		return nil, fmt.Errorf("%w: key %s of engine %s", errs.ErrKeyNotFound, keyID, engineID)
	}

	exists, key, err := s.SelectExistsByKeyID(ctx, keyID, engineID)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, fmt.Errorf("%w: key %s of engine %s", errs.ErrKeyNotFound, keyID, engineID)
	}
	return key, nil
}
