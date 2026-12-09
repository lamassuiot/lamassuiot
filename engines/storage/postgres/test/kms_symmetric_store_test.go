package postgrestest

import (
	"context"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newAESKey(engineID, name string) *models.Key {
	return &models.Key{EngineID: engineID, EngineKeyID: "ref-" + name, Name: name, Algorithm: "AES", Size: 256,
		Metadata: map[string]any{}} // no CreationTS: InsertKey stamps now, which the activation date is compared with
}

// An AES key is one SymmetricKey object: sensitive, non-extractable, Pre-Active without an activation date (C4).
func TestInsertKeySymmetric(t *testing.T) {
	_, kms, _ := newKMSAndCertStores(t)
	ctx := context.Background()
	ecb := kmip.ModeECB

	stored, err := kms.InsertKey(ctx, storage.KeyCreation{Key: newAESKey("e1", "aes"), ObjectType: kmip.SymmetricKey,
		UsageMask: int(kmip.UsageEncrypt | kmip.UsageDecrypt), Parameters: &kmip.CryptographicParameters{BlockCipherMode: &ecb}})
	require.NoError(t, err)
	assert.Equal(t, "SymmetricKey", stored.ObjectType)
	assert.Equal(t, "PreActive", stored.State)
	assert.Empty(t, stored.PublicKeyID)
	assert.Empty(t, stored.PublicKey)
	assert.Empty(t, stored.Digest)
	assert.False(t, stored.HasPrivateKey)
	assert.Equal(t, 12, stored.CryptographicUsageMask)

	found, o, err := kms.SelectObject(ctx, stored.ID)
	require.NoError(t, err)
	require.True(t, found)
	assert.True(t, o.Sensitive)
	assert.True(t, o.AlwaysSensitive)
	assert.False(t, o.Extractable)
	assert.True(t, o.NeverExtractable)
	assert.Nil(t, o.ActivationDate)
	assert.Empty(t, o.Links)
	require.NotNil(t, o.CryptographicParameters)
	assert.Equal(t, kmip.ModeECB, *o.CryptographicParameters.BlockCipherMode)

	past := time.Now().Add(-time.Hour)
	limits := &kmip.UsageLimits{Total: 10, Count: 10, Unit: kmip.UnitObject}
	active, err := kms.InsertKey(ctx, storage.KeyCreation{Key: newAESKey("e1", "aes-active"), ObjectType: kmip.SymmetricKey,
		UsageMask: 12, ActivationDate: &past, UsageLimits: limits})
	require.NoError(t, err)
	assert.Equal(t, "Active", active.State)
	_, o, err = kms.SelectObject(ctx, active.ID)
	require.NoError(t, err)
	assert.Nil(t, o.CryptographicParameters)
	assert.Equal(t, limits, o.UsageLimits)
	require.NotNil(t, o.ActivationDate)
	assert.WithinDuration(t, past, *o.ActivationDate, time.Second)

	future := time.Now().Add(time.Hour)
	later, err := kms.InsertKey(ctx, storage.KeyCreation{Key: newAESKey("e1", "aes-later"), ObjectType: kmip.SymmetricKey,
		UsageMask: 12, ActivationDate: &future})
	require.NoError(t, err)
	assert.Equal(t, "PreActive", later.State, "an activation date in the future: Pre-Active until then")

	again := newAESKey("e1", "aes-2")
	again.EngineKeyID = "ref-aes"
	_, err = kms.InsertKey(ctx, storage.KeyCreation{Key: again, ObjectType: kmip.SymmetricKey, UsageMask: 12})
	assert.ErrorIs(t, err, errs.ErrKeyAlreadyExists, "one engine reference, one object")
}

// Create Key Pair over KMIP may name the public object, under the same uniqueness rule as every name (C4 D25).
func TestInsertKeyPublicName(t *testing.T) {
	_, kms, _ := newKMSAndCertStores(t)
	ctx := context.Background()
	now := time.Now()

	priv := newPairKey("e1", "priv")
	priv.CreationTS = time.Time{}
	pair, err := kms.InsertKey(ctx, storage.KeyCreation{Key: priv, ObjectType: kmip.PrivateKey,
		ActivationDate: &now, UsageMask: int(kmip.UsageSign), PublicUsageMask: int(kmip.UsageVerify), PublicName: "pub"})
	require.NoError(t, err)
	assert.Equal(t, "Active", pair.State)
	assert.Equal(t, int(kmip.UsageSign), pair.CryptographicUsageMask)
	_, pub, err := kms.SelectObject(ctx, pair.PublicKeyID)
	require.NoError(t, err)
	assert.Equal(t, "pub", pub.Name)
	assert.Equal(t, int(kmip.UsageVerify), pub.UsageMask)
	assert.Equal(t, "Active", pub.State)

	_, err = kms.Insert(ctx, newPairKey("e1", "pub"))
	assert.ErrorIs(t, err, errs.ErrKeyNameExists)
}

// Insert keeps what REST has always created: Active objects with the masks of C2.
func TestInsertKeepsRESTDefaults(t *testing.T) {
	_, kms, _ := newKMSAndCertStores(t)
	ctx := context.Background()
	key, err := kms.Insert(ctx, newPairKey("e1", "rest"))
	require.NoError(t, err)
	assert.Equal(t, "Active", key.State)
	_, priv, _ := kms.SelectObject(ctx, key.ID)
	_, pub, _ := kms.SelectObject(ctx, key.PublicKeyID)
	assert.Equal(t, 12289, priv.UsageMask)
	assert.Equal(t, 2, pub.UsageMask)
	assert.False(t, priv.Sensitive)
	require.NotNil(t, priv.ActivationDate)
}
