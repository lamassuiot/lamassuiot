package postgrestest

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/engines/storage/postgres"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func change(o *models.ManagedObject, from string) storage.StateChange {
	return storage.StateChange{Object: o, From: from}
}

// The KMS reads a managed object, either half of a pair, and changes its state with a compare-and-set (C3).
func TestKMSStoreLifecycle(t *testing.T) {
	suite, kms, certs := newKMSAndCertStores(t)
	ctx := context.Background()

	t.Run("SelectObject reads the public half of a pair", func(t *testing.T) {
		key, err := kms.Insert(ctx, newPairKey("e1", "obj"))
		require.NoError(t, err)

		found, pub, err := kms.SelectObject(ctx, key.PublicKeyID)
		require.NoError(t, err)
		require.True(t, found)
		assert.Equal(t, "PublicKey", pub.ObjectType)
		assert.Equal(t, "Active", pub.State)
		assert.Equal(t, 2, pub.UsageMask)
		assert.Empty(t, pub.EngineID)
		assert.Equal(t, []kmip.Link{{Type: kmip.LinkPrivateKey, LinkedObjectID: key.ID}}, pub.Links)
		require.NotNil(t, pub.InitialDate)
		assert.Nil(t, pub.DeactivationDate)

		found, priv, err := kms.SelectObject(ctx, key.ID)
		require.NoError(t, err)
		require.True(t, found)
		assert.Equal(t, "PrivateKey", priv.ObjectType)
		assert.Equal(t, "e1", priv.EngineID)
		assert.Equal(t, "ref-obj", priv.EngineKeyID)
		assert.Equal(t, "obj", priv.Name)
		assert.Equal(t, 12289, priv.UsageMask)
		assert.Equal(t, []string{"alias-obj"}, priv.AlternativeNames)
		assert.Equal(t, []string{"t1", "t2"}, priv.ObjectGroups)
		assert.Equal(t, []kmip.Link{{Type: kmip.LinkPublicKey, LinkedObjectID: key.PublicKeyID}}, priv.Links)

		found, _, err = kms.SelectObject(ctx, "00000000-0000-4000-8000-000000000000")
		require.NoError(t, err)
		assert.False(t, found)
	})

	t.Run("SelectExistsByObjectID returns the row of either half", func(t *testing.T) {
		in := newPairKey("e1", "row")
		in.Aliases = nil
		key, err := kms.Insert(ctx, in)
		require.NoError(t, err)
		for _, id := range []string{key.ID, key.PublicKeyID} {
			found, row, err := kms.SelectExistsByObjectID(ctx, id)
			require.NoError(t, err)
			require.True(t, found)
			assert.Equal(t, key.ID, row.ID)
		}
	})

	t.Run("UpdateState writes state, dates, reason and mask", func(t *testing.T) {
		in := newPairKey("e1", "cas")
		in.Aliases = nil
		key, err := kms.Insert(ctx, in)
		require.NoError(t, err)
		_, obj, err := kms.SelectObject(ctx, key.ID)
		require.NoError(t, err)

		when := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
		obj.State, obj.DeactivationDate, obj.LastChangeDate = "Deactivated", &when, &when
		obj.RevocationReason = &kmip.RevocationReason{Code: kmip.RevocationCessationOfOperation, Message: "retired"}
		require.NoError(t, kms.UpdateState(ctx, []storage.StateChange{change(obj, "Active")}, storage.UpdateStateOptions{}, nil))

		_, got, err := kms.SelectObject(ctx, key.ID)
		require.NoError(t, err)
		assert.Equal(t, "Deactivated", got.State)
		assert.True(t, when.Equal(*got.DeactivationDate))
		assert.Equal(t, obj.RevocationReason, got.RevocationReason)
		assert.Equal(t, 12289, got.UsageMask)

		// Review Focus 2: the second writer read Active too, and loses.
		obj.State = "Compromised"
		err = kms.UpdateState(ctx, []storage.StateChange{change(obj, "Active")}, storage.UpdateStateOptions{}, nil)
		assert.ErrorIs(t, err, errs.ErrKeyStateChanged)
		_, got, _ = kms.SelectObject(ctx, key.ID)
		assert.Equal(t, "Deactivated", got.State)
	})

	t.Run("two concurrent compare-and-sets from the same state: one wins", func(t *testing.T) {
		in := newPairKey("e1", "race")
		in.Aliases = nil
		key, err := kms.Insert(ctx, in)
		require.NoError(t, err)
		var wg sync.WaitGroup
		results := make([]error, 2)
		for i, to := range []string{"Deactivated", "Compromised"} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, obj, _ := kms.SelectObject(ctx, key.ID)
				obj.State = to
				results[i] = kms.UpdateState(ctx, []storage.StateChange{change(obj, "Active")}, storage.UpdateStateOptions{}, nil)
			}()
		}
		wg.Wait()
		failures := 0
		for _, err := range results {
			if err != nil {
				assert.ErrorIs(t, err, errs.ErrKeyStateChanged)
				failures++
			}
		}
		assert.Equal(t, 1, failures)
	})

	t.Run("the mask is always intersected", func(t *testing.T) {
		in := newPairKey("e1", "mask")
		in.Aliases = nil
		key, err := kms.Insert(ctx, in)
		require.NoError(t, err)
		_, a, _ := kms.SelectObject(ctx, key.ID)
		_, b, _ := kms.SelectObject(ctx, key.ID)
		a.UsageMask = int(kmip.UsageCRLSign | kmip.UsageSign)
		b.UsageMask = int(kmip.UsageCRLSign | kmip.UsageCertificateSign)
		require.NoError(t, kms.UpdateState(ctx, []storage.StateChange{change(a, "Active")}, storage.UpdateStateOptions{}, nil))
		require.NoError(t, kms.UpdateState(ctx, []storage.StateChange{change(b, "Active")}, storage.UpdateStateOptions{}, nil))
		_, got, _ := kms.SelectObject(ctx, key.ID)
		assert.Equal(t, int(kmip.UsageCRLSign), got.UsageMask, "Review Focus 6: never widened")
	})

	t.Run("a CA certificate on either half refuses the change and nothing is written", func(t *testing.T) {
		in := newPairKey("e1", "held")
		in.Aliases = nil
		key, err := kms.Insert(ctx, in)
		require.NoError(t, err)
		cert := certificateOfKey(t, 951, "e1", key.PublicKeyID)
		cert.IsCA = true
		_, err = certs.Insert(ctx, cert)
		require.NoError(t, err)

		_, obj, _ := kms.SelectObject(ctx, key.ID)
		obj.State = "Deactivated"
		ran := false
		err = kms.UpdateState(ctx, []storage.StateChange{change(obj, "Active")}, storage.UpdateStateOptions{RefuseInUse: true},
			func() error { ran = true; return nil })
		assert.ErrorIs(t, err, errs.ErrKeyInUse)
		assert.ErrorContains(t, err, cert.SerialNumber)
		assert.False(t, ran)
		_, got, _ := kms.SelectObject(ctx, key.ID)
		assert.Equal(t, "Active", got.State)

		require.NoError(t, kms.UpdateState(ctx, []storage.StateChange{change(obj, "Active")}, storage.UpdateStateOptions{}, nil),
			"without RefuseInUse the change is written")
	})

	t.Run("an fn error rolls the change back", func(t *testing.T) {
		in := newPairKey("e1", "rollback")
		in.Aliases = nil
		key, err := kms.Insert(ctx, in)
		require.NoError(t, err)
		_, obj, _ := kms.SelectObject(ctx, key.ID)
		obj.State = "Deactivated"
		boom := errors.New("engine refused")
		err = kms.UpdateState(ctx, []storage.StateChange{change(obj, "Active")}, storage.UpdateStateOptions{}, func() error { return boom })
		assert.ErrorIs(t, err, boom)
		_, got, _ := kms.SelectObject(ctx, key.ID)
		assert.Equal(t, "Active", got.State)
	})

	t.Run("ConsumeUsage locks the row and writes the new limits", func(t *testing.T) {
		in := newPairKey("e1", "limited")
		in.Aliases = nil
		key, err := kms.Insert(ctx, in)
		require.NoError(t, err)
		require.NoError(t, suite.DB[postgres.KMS_SCHEMA].Exec(`UPDATE managed_objects SET usage_limits = '{"total":2,"count":2,"unit":"Object"}' WHERE id = ?`, key.ID).Error)

		var wg sync.WaitGroup
		errsSeen := make([]error, 3)
		for i := range errsSeen {
			wg.Add(1)
			go func() {
				defer wg.Done()
				errsSeen[i] = kms.ConsumeUsage(ctx, key.ID, func(o *models.ManagedObject) (*kmip.UsageLimits, error) {
					if o.UsageLimits.Count < 1 {
						return nil, errs.ErrKeyUsageLimitExceeded
					}
					l := *o.UsageLimits
					l.Count--
					return &l, nil
				})
			}()
		}
		wg.Wait()
		exceeded := 0
		for _, err := range errsSeen {
			if err != nil {
				assert.ErrorIs(t, err, errs.ErrKeyUsageLimitExceeded)
				exceeded++
			}
		}
		assert.Equal(t, 1, exceeded, "two units for three concurrent uses")
		_, got, _ := kms.SelectObject(ctx, key.ID)
		assert.EqualValues(t, 0, got.UsageLimits.Count)
	})
}

// A destroyed key no longer holds its material (C3): it is not found by its public key and does not stop the same key
// material from being stored again in its engine, under a new object.
func TestDestroyedKeyReleasesItsMaterial(t *testing.T) {
	_, kms, _ := newKMSAndCertStores(t)
	ctx := context.Background()

	old, err := kms.Insert(ctx, newPairKey("e1", "reborn"))
	require.NoError(t, err)
	for _, id := range []string{old.ID, old.PublicKeyID} {
		_, o, err := kms.SelectObject(ctx, id)
		require.NoError(t, err)
		o.State = "Destroyed"
		require.NoError(t, kms.UpdateState(ctx, []storage.StateChange{change(o, "Active")}, storage.UpdateStateOptions{}, nil))
	}

	byDigest, err := kms.SelectByDigest(ctx, fakeDigest("reborn"))
	require.NoError(t, err)
	assert.Empty(t, byDigest, "a destroyed key is not found by its public key")
	found, _, err := kms.SelectByEngineKeyID(ctx, "e1", "ref-reborn")
	require.NoError(t, err)
	assert.False(t, found)

	again := newPairKey("e1", "reborn")
	again.Name, again.Aliases = "reborn-again", nil
	fresh, err := kms.Insert(ctx, again)
	require.NoError(t, err, "same digest and engine reference as the destroyed key")
	assert.NotEqual(t, old.ID, fresh.ID)

	byDigest, err = kms.SelectByDigest(ctx, fakeDigest("reborn"))
	require.NoError(t, err)
	require.Len(t, byDigest, 1)
	assert.Equal(t, fresh.ID, byDigest[0].ID)
	found, kept, err := kms.SelectExistsByID(ctx, old.ID)
	require.NoError(t, err)
	require.True(t, found, "the destroyed key keeps its row")
	assert.Equal(t, "Destroyed", kept.State)

	_, err = kms.Insert(ctx, func() *models.Key { k := newPairKey("e1", "reborn"); k.Name, k.Aliases = "third", nil; return k }())
	assert.ErrorIs(t, err, errs.ErrKeyAlreadyExists, "a live copy still blocks a second one")
}

// Compromise is for good: a key destroyed after being compromised keeps blocking its material, and is still found by
// its public key (final review, Important 1).
func TestDestroyedCompromisedKeyKeepsItsMaterial(t *testing.T) {
	_, kms, _ := newKMSAndCertStores(t)
	ctx := context.Background()

	old, err := kms.Insert(ctx, newPairKey("e1", "leaked"))
	require.NoError(t, err)
	_, o, err := kms.SelectObject(ctx, old.ID)
	require.NoError(t, err)
	o.State = "DestroyedCompromised"
	require.NoError(t, kms.UpdateState(ctx, []storage.StateChange{change(o, "Active")}, storage.UpdateStateOptions{}, nil))

	byDigest, err := kms.SelectByDigest(ctx, fakeDigest("leaked"))
	require.NoError(t, err)
	require.Len(t, byDigest, 1)
	assert.Equal(t, "DestroyedCompromised", byDigest[0].State)

	again := newPairKey("e1", "leaked")
	again.Name, again.Aliases = "leaked-again", nil
	_, err = kms.Insert(ctx, again)
	assert.ErrorIs(t, err, errs.ErrKeyAlreadyExists)
}

// A PKCS#11 URI stored before C2 is an engine reference too: it no longer finds a destroyed key (PR review F8).
func TestLegacyIDDoesNotFindADestroyedKey(t *testing.T) {
	suite, kms, _ := newKMSAndCertStores(t)
	ctx := context.Background()
	key, err := kms.Insert(ctx, newPairKey("e1", "legacy-dead"))
	require.NoError(t, err)
	require.NoError(t, suite.DB[postgres.KMS_SCHEMA].Exec(`INSERT INTO legacy_key_ids (engine_id, key_id, object_id) VALUES ('e1', 'old-ski-dead', ?)`, key.ID).Error)
	found, _, err := kms.SelectByLegacyID(ctx, "e1", "old-ski-dead")
	require.NoError(t, err)
	require.True(t, found)

	for _, id := range []string{key.ID, key.PublicKeyID} {
		_, o, err := kms.SelectObject(ctx, id)
		require.NoError(t, err)
		o.State = "Destroyed"
		require.NoError(t, kms.UpdateState(ctx, []storage.StateChange{change(o, "Active")}, storage.UpdateStateOptions{}, nil))
	}
	found, _, err = kms.SelectByLegacyID(ctx, "e1", "old-ski-dead")
	require.NoError(t, err)
	assert.False(t, found)
}

// A certificate insert takes a KEY SHARE lock on the key's object (its foreign key). UpdateState with the CA guard waits
// for it, so a certificate that commits meanwhile is seen by kms.key_in_use instead of slipping past it (PR review F1).
func TestGuardedStateChangeWaitsForAConcurrentReference(t *testing.T) {
	suite, kms, _ := newKMSAndCertStores(t)
	ctx := context.Background()
	key, err := kms.Insert(ctx, newPairKey("e1", "raced"))
	require.NoError(t, err)

	tx := suite.DB[postgres.KMS_SCHEMA].Begin()
	require.NoError(t, tx.Exec(`SELECT 1 FROM managed_objects WHERE id = ? FOR KEY SHARE`, key.PublicKeyID).Error)

	done := make(chan error, 1)
	go func() {
		_, o, err := kms.SelectObject(ctx, key.ID)
		if err != nil {
			done <- err
			return
		}
		o.State = "Deactivated"
		done <- kms.UpdateState(ctx, []storage.StateChange{change(o, "Active")}, storage.UpdateStateOptions{RefuseInUse: true}, nil)
	}()
	select {
	case err := <-done:
		t.Fatalf("UpdateState did not wait for the transaction referencing the key: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	require.NoError(t, tx.Commit().Error)
	require.NoError(t, <-done)
}
