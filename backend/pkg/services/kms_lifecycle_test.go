package services

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/cryptoengines"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// lifecycleKMS is a KMS over the in-memory repository with one spy engine and one ECDSA key pair created over REST.
func lifecycleKMS(t *testing.T) (services.KMSService, *memKMSRepo, *spyBackendEngine, *models.Key) {
	t.Helper()
	engine := newSpyBackendEngine()
	svc, repo := newTestKMS(t, "e1", engine)
	key, err := svc.CreateKey(context.Background(), services.CreateKeyInput{Algorithm: "ECDSA", Size: 256, Name: "k"})
	require.NoError(t, err)
	engine.calls = nil
	return svc, repo, engine, key
}

var ctx = context.Background()

func byKey(id string) services.KeyActionInput { return services.KeyActionInput{Identifier: id} }

func cessation(id string) services.RevokeKeyInput {
	return services.RevokeKeyInput{KeyActionInput: byKey(id), Reason: kmip.RevocationCessationOfOperation}
}

func compromised(in services.KeyActionInput) services.RevokeKeyInput {
	return services.RevokeKeyInput{KeyActionInput: in, Reason: kmip.RevocationKeyCompromise}
}

func TestActivateKeyPreActive(t *testing.T) {
	svc, repo, _, _ := lifecycleKMS(t)
	repo.add(&models.Key{ID: idOne, EngineID: "e1", EngineKeyID: "x", HasPrivateKey: true, Algorithm: "ECDSA", Size: 256, State: "PreActive"})

	key, err := svc.ActivateKey(ctx, byKey(idOne))
	require.NoError(t, err)
	assert.Equal(t, "Active", key.State)
	_, priv, _ := repo.SelectObject(ctx, idOne)
	require.NotNil(t, priv.ActivationDate)
	assert.WithinDuration(t, time.Now(), *priv.ActivationDate, time.Minute)
	_, pub, _ := repo.SelectObject(ctx, key.PublicKeyID)
	assert.Equal(t, "Active", pub.State, "REST acts on both objects of the pair (D3)")
}

func TestActivateKeyActiveIsWrongState(t *testing.T) {
	svc, _, _, key := lifecycleKMS(t)
	_, err := svc.ActivateKey(ctx, byKey(key.ID))
	assert.ErrorIs(t, err, errs.ErrKeyWrongState)
}

// Review Focus 5: removing a key over REST is deactivate, then destroy; the engine is called once, for the private half.
func TestDeactivateThenDestroy(t *testing.T) {
	svc, repo, engine, key := lifecycleKMS(t)

	got, err := svc.RevokeKey(ctx, cessation(key.ID))
	require.NoError(t, err)
	assert.Equal(t, "Deactivated", got.State)
	_, priv, _ := repo.SelectObject(ctx, key.ID)
	require.NotNil(t, priv.DeactivationDate)
	assert.Equal(t, &kmip.RevocationReason{Code: kmip.RevocationCessationOfOperation}, priv.RevocationReason)
	assert.Empty(t, engine.calls)

	got, err = svc.DestroyKey(ctx, byKey(key.ID))
	require.NoError(t, err)
	assert.Equal(t, "Destroyed", got.State)
	assert.Equal(t, []string{"Destroy"}, engine.calls)
	assert.NotContains(t, engine.keys, key.EngineKeyID)
	_, pub, _ := repo.SelectObject(ctx, key.PublicKeyID)
	assert.Equal(t, "Destroyed", pub.State)
	require.NotNil(t, pub.DestroyDate)

	found, row, err := repo.SelectExistsByID(ctx, key.ID)
	require.NoError(t, err)
	assert.True(t, found, "the metadata stays (decision 10)")
	assert.Equal(t, "Destroyed", row.State)
}

func TestDestroyActiveIsWrongState(t *testing.T) {
	svc, _, engine, key := lifecycleKMS(t)
	_, err := svc.DestroyKey(ctx, byKey(key.ID))
	assert.ErrorIs(t, err, errs.ErrKeyWrongState)
	assert.Empty(t, engine.calls)
}

func TestDestroyTwiceIsObjectDestroyed(t *testing.T) {
	svc, _, engine, key := lifecycleKMS(t)
	_, err := svc.RevokeKey(ctx, cessation(key.ID))
	require.NoError(t, err)
	_, err = svc.DestroyKey(ctx, byKey(key.ID))
	require.NoError(t, err)
	_, err = svc.DestroyKey(ctx, byKey(key.ID))
	assert.ErrorIs(t, err, errs.ErrKeyDestroyed)
	assert.Equal(t, []string{"Destroy"}, engine.calls)
}

type failingDestroyEngine struct{ *spyBackendEngine }

func (e failingDestroyEngine) Destroy(context.Context, cryptoengines.KeyRef) error {
	return errors.New("DeleteKey is not supported by this engine")
}

// Review Focus 1: an engine that cannot destroy leaves the key as it was.
func TestDestroyEngineErrorKeepsState(t *testing.T) {
	engine := failingDestroyEngine{newSpyBackendEngine()}
	svc, repo := newTestKMS(t, "e1", engine)
	key, err := svc.CreateKey(ctx, services.CreateKeyInput{Algorithm: "ECDSA", Size: 256, Name: "k"})
	require.NoError(t, err)
	_, err = svc.RevokeKey(ctx, cessation(key.ID))
	require.NoError(t, err)

	_, err = svc.DestroyKey(ctx, byKey(key.ID))
	require.Error(t, err)
	assert.NotErrorIs(t, err, errs.ErrKeyWrongState)
	_, priv, _ := repo.SelectObject(ctx, key.ID)
	assert.Equal(t, "Deactivated", priv.State)
	assert.Nil(t, priv.DestroyDate)
}

// Review Focus 4 (D1): every revoke and destroy pass the CA guard; restricting does not.
func TestRevokeCompromiseRefusedInUse(t *testing.T) {
	svc, repo, _, key := lifecycleKMS(t)
	repo.inUse[key.PublicKeyID] = "certificate aa"
	_, err := svc.RevokeKey(ctx, compromised(byKey(key.ID)))
	assert.ErrorIs(t, err, errs.ErrKeyInUse)
	assert.ErrorContains(t, err, "certificate aa")
}

func TestDeactivateRefusedInUse(t *testing.T) {
	svc, repo, _, key := lifecycleKMS(t)
	repo.inUse[key.ID] = "CRL settings of CA ca-1"
	_, err := svc.RevokeKey(ctx, cessation(key.ID))
	assert.ErrorIs(t, err, errs.ErrKeyInUse)
	_, priv, _ := repo.SelectObject(ctx, key.ID)
	assert.Equal(t, "Active", priv.State)
}

func TestRestrictAllowedInUse(t *testing.T) {
	svc, repo, _, key := lifecycleKMS(t)
	repo.inUse[key.ID] = "certificate aa"
	got, err := svc.RestrictKey(ctx, services.RestrictKeyInput{KeyActionInput: byKey(key.ID), Keep: kmip.UsageCRLSign})
	require.NoError(t, err)
	assert.Equal(t, int(kmip.UsageCRLSign), got.CryptographicUsageMask)
	assert.Equal(t, "Active", got.State)
}

func TestRestrictPairKeepsPublicVerify(t *testing.T) {
	svc, repo, _, key := lifecycleKMS(t)
	_, err := svc.RestrictKey(ctx, services.RestrictKeyInput{KeyActionInput: byKey(key.ID), Keep: kmip.UsageCRLSign})
	require.NoError(t, err)
	_, pub, _ := repo.SelectObject(ctx, key.PublicKeyID)
	assert.Equal(t, int(kmip.UsageVerify), pub.UsageMask)
}

func TestRestrictCannotWiden(t *testing.T) {
	svc, repo, _, key := lifecycleKMS(t)
	_, err := svc.RestrictKey(ctx, services.RestrictKeyInput{KeyActionInput: byKey(key.ID), Keep: kmip.UsageEncrypt})
	assert.ErrorIs(t, err, errs.ErrValidateBadRequest)
	_, priv, _ := repo.SelectObject(ctx, key.ID)
	assert.Equal(t, 12289, priv.UsageMask)
}

func TestRestrictPublicOnlyIsBadRequest(t *testing.T) {
	svc, repo, _, key := lifecycleKMS(t)
	repo.add(&models.Key{ID: idTwo, Algorithm: "ECDSA", Size: 256})
	_, err := svc.RestrictKey(ctx, services.RestrictKeyInput{KeyActionInput: byKey(idTwo), Keep: kmip.UsageVerify})
	assert.ErrorIs(t, err, errs.ErrValidateBadRequest)
	_, err = svc.RestrictKey(ctx, services.RestrictKeyInput{KeyActionInput: services.KeyActionInput{ObjectID: key.PublicKeyID}, Keep: kmip.UsageVerify})
	assert.ErrorIs(t, err, errs.ErrValidateBadRequest)
}

// Review Focus 5: KMIP names one object; Destroy of the public half never reaches the engine.
func TestObjectIDActsOnOneObject(t *testing.T) {
	svc, repo, engine, key := lifecycleKMS(t)
	pubOnly := services.KeyActionInput{ObjectID: key.PublicKeyID}
	_, err := svc.RevokeKey(ctx, services.RevokeKeyInput{KeyActionInput: pubOnly, Reason: kmip.RevocationSuperseded})
	require.NoError(t, err)
	got, err := svc.DestroyKey(ctx, pubOnly)
	require.NoError(t, err)
	assert.Equal(t, key.ID, got.ID, "the row the object belongs to")

	_, pub, _ := repo.SelectObject(ctx, key.PublicKeyID)
	assert.Equal(t, "Destroyed", pub.State)
	_, priv, _ := repo.SelectObject(ctx, key.ID)
	assert.Equal(t, "Active", priv.State)
	assert.Empty(t, engine.calls)
}

func TestObjectIDNotFound(t *testing.T) {
	svc, _, _, _ := lifecycleKMS(t)
	_, err := svc.ActivateKey(ctx, services.KeyActionInput{ObjectID: "00000000-0000-4000-8000-000000000000"})
	assert.ErrorIs(t, err, errs.ErrKeyNotFound)
}

func TestRevokeNonCompromiseWithDateIsBadRequest(t *testing.T) {
	svc, _, _, key := lifecycleKMS(t)
	in := cessation(key.ID)
	when := time.Now()
	in.CompromiseOccurrenceDate = &when
	_, err := svc.RevokeKey(ctx, in)
	assert.ErrorIs(t, err, errs.ErrValidateBadRequest)
}

func TestKeyActionInputNeedsExactlyOne(t *testing.T) {
	svc, _, _, key := lifecycleKMS(t)
	_, err := svc.ActivateKey(ctx, services.KeyActionInput{})
	assert.ErrorIs(t, err, errs.ErrValidateBadRequest)
	_, err = svc.DestroyKey(ctx, services.KeyActionInput{Identifier: key.ID, ObjectID: key.ID})
	assert.ErrorIs(t, err, errs.ErrValidateBadRequest)
}

// A destroyed key releases its material: importing the same private key again creates a new key, and the public key
// finds only that one (C3).
func TestImportAfterDestroyCreatesANewKey(t *testing.T) {
	engine := newSpyBackendEngine()
	svc, _ := newTestKMS(t, "e1", engine)
	priv := newECKey(t)
	old, err := svc.ImportKey(ctx, services.ImportKeyInput{PrivateKey: priv, EngineID: "e1", Name: "first"})
	require.NoError(t, err)
	_, err = svc.RevokeKey(ctx, cessation(old.ID))
	require.NoError(t, err)
	_, err = svc.DestroyKey(ctx, byKey(old.ID))
	require.NoError(t, err)

	fresh, err := svc.ImportKey(ctx, services.ImportKeyInput{PrivateKey: priv, EngineID: "e1", Name: "second"})
	require.NoError(t, err)
	assert.NotEqual(t, old.ID, fresh.ID)
	assert.Equal(t, "Active", fresh.State)

	keys, err := svc.GetKeysByPublicKey(ctx, services.GetKeysByPublicKeyInput{PublicKey: priv.Public()})
	require.NoError(t, err)
	require.Len(t, keys, 1)
	assert.Equal(t, fresh.ID, keys[0].ID)
}

// Final review, Important 1: importing the private key of a public-only key must not bring a Compromised or
// Deactivated key back to Active, and compromised material is never imported again, even once destroyed.
func TestImportDoesNotReviveARetiredPublicOnlyKey(t *testing.T) {
	for name, revoke := range map[string]services.RevokeKeyInput{
		"compromised": compromised(byKey(idTwo)),
		"deactivated": cessation(idTwo),
	} {
		t.Run(name, func(t *testing.T) {
			engine := newSpyBackendEngine()
			svc, repo := newTestKMS(t, "e1", engine)
			priv := newECKey(t)
			pub, digest := storedPublicKey(t, priv)
			repo.add(&models.Key{ID: idTwo, Digest: digest, PublicKey: pub, Algorithm: "ECDSA", Size: 256})
			_, err := svc.RevokeKey(ctx, revoke)
			require.NoError(t, err)

			_, err = svc.ImportKey(ctx, services.ImportKeyInput{PrivateKey: priv, EngineID: "e1"})
			require.ErrorIs(t, err, errs.ErrKeyWrongState)
			assert.NotContains(t, engine.calls, "Import", "refused before the engine")
			assert.False(t, repo.rows[idTwo].HasPrivateKey)
		})
	}
}

func TestImportOfCompromisedMaterialIsRefused(t *testing.T) {
	engine := newSpyBackendEngine()
	svc, _ := newTestKMS(t, "e1", engine)
	priv := newECKey(t)
	old, err := svc.ImportKey(ctx, services.ImportKeyInput{PrivateKey: priv, EngineID: "e1", Name: "leaked"})
	require.NoError(t, err)
	_, err = svc.RevokeKey(ctx, compromised(byKey(old.ID)))
	require.NoError(t, err)
	_, err = svc.DestroyKey(ctx, byKey(old.ID))
	require.NoError(t, err)

	_, err = svc.ImportKey(ctx, services.ImportKeyInput{PrivateKey: priv, EngineID: "e1", Name: "again"})
	require.ErrorIs(t, err, errs.ErrKeyWrongState)
}

// Final review, Important 3: the text of engine and storage errors is logged, not returned: it can carry hosts, URLs or
// ARNs (the C2 rule of ImportKey).
func TestLifecycleErrorsDoNotCarryEngineOrStorageText(t *testing.T) {
	const secret = "arn:aws:kms:eu-west-1:123456789012 at db-host-7"

	engine := failingDestroyEngine{newSpyBackendEngine()}
	svc, repo := newTestKMS(t, "e1", engine)
	key, err := svc.CreateKey(ctx, services.CreateKeyInput{Algorithm: "ECDSA", Size: 256, Name: "k"})
	require.NoError(t, err)
	_, err = svc.RevokeKey(ctx, cessation(key.ID))
	require.NoError(t, err)
	_, err = svc.DestroyKey(ctx, byKey(key.ID))
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "DeleteKey is not supported", "engine text")

	repo.updateErr = errors.New(secret)
	_, err = svc.RestrictKey(ctx, services.RestrictKeyInput{KeyActionInput: byKey(key.ID), Keep: kmip.UsageCRLSign})
	require.Error(t, err)
	assert.NotContains(t, err.Error(), secret, "restrict")
	_, err = svc.ActivateKey(ctx, byKey(key.ID))
	require.Error(t, err)
	assert.NotContains(t, err.Error(), secret, "state change")
	repo.updateErr = nil

	repo.objectErr = errors.New(secret)
	for name, call := range map[string]func() error{
		"sign": func() error { _, err := svc.SignMessage(ctx, signInput(key.ID)); return err },
		"attributes": func() error {
			_, err := svc.GetKeyAttributes(ctx, services.GetKeyAttributesInput{KeyActionInput: byKey(key.ID)})
			return err
		},
		"check": func() error {
			_, err := svc.CheckKey(ctx, services.CheckKeyInput{KeyActionInput: byKey(key.ID)})
			return err
		},
	} {
		err := call()
		require.Error(t, err, name)
		assert.NotContains(t, err.Error(), secret, name)
	}
}

func signInput(id string) services.SignMessageInput {
	return services.SignMessageInput{Identifier: id, Algorithm: "ECDSA_SHA_256", Message: []byte("m"), MessageType: models.Raw}
}
