package catokms

import (
	"context"
	"encoding/json"
	"time"

	"gorm.io/gorm"
)

// KMSKey is a row of kms.kms_keys as this tool reads and writes it: the key of a CA, named in its crypto engine by
// KeyID. The KMS reads kms_keys only through its migrations (C2 converts the rows into managed objects), so the tool
// writes the table, whatever the version of the kms schema.
type KMSKey struct {
	KeyID         string
	Digest        string
	EngineID      string
	Name          string
	Algorithm     string
	Size          int
	PublicKey     string
	HasPrivateKey bool
	CreationTS    time.Time
	Aliases       []string
	Tags          []string
	Metadata      map[string]any
}

func (k *KMSKey) jsonColumns() (metadata, aliases, tags string, err error) {
	for _, c := range []struct {
		v   any
		out *string
	}{{k.Metadata, &metadata}, {k.Aliases, &aliases}, {k.Tags, &tags}} {
		b, err := json.Marshal(c.v)
		if err != nil {
			return "", "", "", err
		}
		*c.out = string(b)
	}
	return metadata, aliases, tags, nil
}

func selectKMSKeyByKeyID(ctx context.Context, db *gorm.DB, keyID, engineID string) (bool, *KMSKey, error) {
	var n int64
	if err := db.WithContext(ctx).Raw(`SELECT count(*) FROM kms_keys WHERE key_id = ? AND engine_id = ?`, keyID, engineID).
		Scan(&n).Error; err != nil {
		return false, nil, err
	}
	if n == 0 {
		return false, nil, nil
	}
	return true, &KMSKey{KeyID: keyID, EngineID: engineID}, nil
}

// v4KMSKeys registers keys in a kms schema past the key identity migration (kms_keys.id and kms_keys.digest), the C2
// one included: kms_keys stays, frozen for the KMS, until the next release, and the ca C2 migration converts the rows
// the tool adds (kms.convert_pending_keys).
type v4KMSKeys struct{ db *gorm.DB }

func newV4KMSKeys(db *gorm.DB) *v4KMSKeys { return &v4KMSKeys{db: db} }

func (v *v4KMSKeys) SelectExistsByKeyID(ctx context.Context, keyID, engineID string) (bool, *KMSKey, error) {
	return selectKMSKeyByKeyID(ctx, v.db, keyID, engineID)
}

func (v *v4KMSKeys) SelectByDigest(ctx context.Context, digest string) ([]*KMSKey, error) {
	var keys []*KMSKey
	if err := v.db.WithContext(ctx).Raw(`SELECT key_id, engine_id, digest FROM kms_keys WHERE digest = ? ORDER BY engine_id, key_id`, digest).
		Scan(&keys).Error; err != nil {
		return nil, err
	}
	return keys, nil
}

// Insert writes the row with its digest; kms_keys assigns the id.
func (v *v4KMSKeys) Insert(ctx context.Context, key *KMSKey) (*KMSKey, error) {
	metadata, aliases, tags, err := key.jsonColumns()
	if err != nil {
		return nil, err
	}
	if err := v.db.WithContext(ctx).Exec(`INSERT INTO kms_keys
		(key_id, engine_id, digest, name, algorithm, size, public_key, has_private_key, creation_ts, metadata, aliases, tags)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?::jsonb, ?::jsonb, ?::jsonb)`,
		key.KeyID, key.EngineID, key.Digest, key.Name, key.Algorithm, key.Size, key.PublicKey, key.HasPrivateKey,
		key.CreationTS, metadata, aliases, tags).Error; err != nil {
		return nil, err
	}
	return key, nil
}
