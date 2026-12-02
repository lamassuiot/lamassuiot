package storage

import (
	"context"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
)

// KMSKeysRepo stores the keys of the KMS as KMIP managed objects (C2). Reads return rows of kms_keys_view; writes go
// to the managed object tables in one transaction.
type KMSKeysRepo interface {
	Count(ctx context.Context) (int, error)
	CountWithFilters(ctx context.Context, queryParams *resources.QueryParameters) (int, error)
	CountByEngineWithFilters(ctx context.Context, engineID string, queryParams *resources.QueryParameters) (int, error)
	SelectAll(ctx context.Context, req StorageListRequest[models.Key]) (string, error)

	// SelectExistsByID looks a key up by the id of its row (in any case). The public half of a pair is not a row.
	SelectExistsByID(ctx context.Context, id string) (bool, *models.Key, error)
	// SelectByDigest returns every key whose public key has the digest: the same public key can be held by several
	// engines.
	SelectByDigest(ctx context.Context, digest string) ([]*models.Key, error)
	// SelectByAlias returns every key with the alias.
	SelectByAlias(ctx context.Context, alias string) ([]*models.Key, error)
	// SelectByLegacyID resolves the (engine, key_id) a key had before C2, as old PKCS#11 URIs carry it.
	SelectByLegacyID(ctx context.Context, engineID, keyID string) (bool, *models.Key, error)
	// SelectByEngineKeyID looks a key up by its backend reference in an engine.
	SelectByEngineKeyID(ctx context.Context, engineID, engineKeyID string) (bool, *models.Key, error)
	SelectExistsByName(ctx context.Context, name string) (bool, *models.Key, error)

	// Insert stores a key: a pair (HasPrivateKey) as a private and a public object, linked both ways, or a public-only
	// key as one public object. Empty ID or PublicKeyID get a new UUID; an empty Digest is derived from PublicKey. It
	// fails with errs.ErrKeyNameExists for a taken name and errs.ErrKeyAlreadyExists when the engine already holds the
	// public key.
	Insert(ctx context.Context, key *models.Key) (*models.Key, error)
	// CompletePair adds the private object of a public-only key (RFC-008 §7): the row becomes the pair, under the
	// private object's id; name, aliases, tags and metadata move to it (the name only when the public-only key had one;
	// otherwise private.Name).
	CompletePair(ctx context.Context, publicKeyID string, private *models.Key) (*models.Key, error)
	// Update writes the name, aliases, tags and metadata of the key's row.
	Update(ctx context.Context, key *models.Key) (*models.Key, error)
	// DeleteWith deletes both objects of the key and runs fn in the same transaction, after the delete: fn does not run
	// for a key a certificate or CRL settings reference (errs.ErrKeyInUse), and an fn error keeps the key.
	DeleteWith(ctx context.Context, id string, fn func() error) error
}
