package storage

import (
	"context"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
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
	// engines. Destroyed keys no longer hold their material and are left out (C3), as in SelectByEngineKeyID; keys destroyed
	// after a compromise stay, so that their material is never imported again.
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
	// InsertKey stores a key as in.ObjectType says: a SymmetricKey as one object (no public key, no digest), a PrivateKey as
	// a pair as Insert does. The state is Active when in.ActivationDate is set and not after in.Key.CreationTS, else
	// PreActive. Insert is InsertKey with REST defaults: Active at creation, the C2 masks.
	InsertKey(ctx context.Context, in KeyCreation) (*models.Key, error)
	// CompletePair adds the private object of a public-only key (RFC-008 §7): the row becomes the pair, under the
	// private object's id; name, aliases, tags and metadata move to it (the name only when the public-only key had one;
	// otherwise private.Name).
	CompletePair(ctx context.Context, publicKeyID string, private *models.Key) (*models.Key, error)
	// Update writes the name, aliases, tags and metadata of the key's row.
	Update(ctx context.Context, key *models.Key) (*models.Key, error)
	// SelectObject reads one managed object by its id (in any case), the public half of a pair included.
	SelectObject(ctx context.Context, id string) (bool, *models.ManagedObject, error)
	// SelectExistsByObjectID returns the row an object belongs to: the pair's row for either of its halves.
	SelectExistsByObjectID(ctx context.Context, id string) (bool, *models.Key, error)
	// UpdateState writes each change's state, lifecycle dates and revocation reason, with a compare-and-set on From
	// (errs.ErrKeyStateChanged when the stored state is no longer From), and intersects the stored usage mask with the
	// change's, so that a mask is never widened. With RefuseInUse it first fails with errs.ErrKeyInUse while a CA still
	// needs the key (kms.key_in_use over the changed objects and their linked ones). fn, when not nil, runs last in the
	// same transaction; any error rolls everything back.
	UpdateState(ctx context.Context, changes []StateChange, opts UpdateStateOptions, fn func() error) error
	// ConsumeUsage locks the object's row, passes the object to consume and writes the usage limits it returns.
	ConsumeUsage(ctx context.Context, id string, consume func(*models.ManagedObject) (*kmip.UsageLimits, error)) error
}

// KeyCreation is everything InsertKey writes for a new key (C4).
type KeyCreation struct {
	// Key carries ID, PublicKeyID, EngineID, EngineKeyID, Name, Algorithm, Size, PublicKey and Digest (empty for AES),
	// Aliases, Tags, Metadata and CreationTS (zero: now).
	Key             *models.Key
	ObjectType      kmip.ObjectType // SymmetricKey, or PrivateKey for a pair
	ActivationDate  *time.Time      // the object is Active iff set and not after CreationTS
	UsageMask       int             // of the symmetric key, or of the private object of a pair
	PublicUsageMask int             // pairs only
	PublicName      string          // pairs only: the Name of the public object, empty for none
	UsageLimits     *kmip.UsageLimits
	Parameters      *kmip.CryptographicParameters // symmetric keys only: their default Cryptographic Parameters
}

// StateChange is the new lifecycle values of one object (state, dates, revocation reason, usage mask) and the state it
// was read in.
type StateChange struct {
	Object *models.ManagedObject
	From   string
}

// UpdateStateOptions tune UpdateState.
type UpdateStateOptions struct {
	// RefuseInUse refuses the change while a CA still needs the key.
	RefuseInUse bool
}
