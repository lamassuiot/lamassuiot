package services

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func sign(svc services.KMSService, key *models.Key) error {
	_, err := svc.SignMessage(ctx, services.SignMessageInput{Identifier: key.ID, Algorithm: "ECDSA_SHA_256",
		Message: []byte("lamassu"), MessageType: models.Raw})
	return err
}

func verify(svc services.KMSService, key *models.Key) error {
	_, err := svc.VerifySignature(ctx, services.VerifySignInput{Identifier: key.ID, Algorithm: "ECDSA_SHA_256",
		Message: []byte("lamassu"), Signature: []byte("not a signature"), MessageType: models.Raw})
	return err
}

func TestSignRefusedWhenDeactivated(t *testing.T) {
	svc, _, engine, key := lifecycleKMS(t)
	require.NoError(t, sign(svc, key))
	_, err := svc.RevokeKey(ctx, cessation(key.ID))
	require.NoError(t, err)
	engine.calls = nil

	assert.ErrorIs(t, sign(svc, key), errs.ErrKeyWrongState)
	assert.Empty(t, engine.calls, "the guard runs before the engine")
}

// The CA signs certificates, CRLs, CSRs and OCSP responses through the same signer: each needs the Sign bit only, so a
// key whose mask has Sign signs them all, and one without it signs none, whatever its CertificateSign and CRLSign bits.
func TestCASignerNeedsTheSignBitOnly(t *testing.T) {
	svc, repo, _, key := lifecycleKMS(t)
	digest := sha256.Sum256([]byte("tbs"))

	repo.object(key.ID).UsageMask = int(kmip.UsageSign)
	_, err := NewKMSCryptoSigner(ctx, *key, svc).Sign(rand.Reader, digest[:], crypto.SHA256)
	assert.NoError(t, err)

	repo.object(key.ID).UsageMask = int(kmip.UsageCertificateSign | kmip.UsageCRLSign)
	_, err = NewKMSCryptoSigner(ctx, *key, svc).Sign(rand.Reader, digest[:], crypto.SHA256)
	assert.ErrorIs(t, err, errs.ErrKeyUsageNotAllowed)
}

// Review Focus 3: a Deactivation Date that has passed stops signing, keeps verifying, and the stored state stays Active.
func TestSignRefusedAfterDeactivationDate(t *testing.T) {
	svc, repo, _, key := lifecycleKMS(t)
	past := time.Now().Add(-time.Minute)
	repo.object(key.ID).DeactivationDate = &past
	repo.object(key.PublicKeyID).DeactivationDate = &past

	assert.ErrorIs(t, sign(svc, key), errs.ErrKeyWrongState)
	assert.NoError(t, verify(svc, key))
	assert.Equal(t, "Active", repo.object(key.ID).State)

	_, err := svc.DestroyKey(ctx, byKey(key.ID))
	require.NoError(t, err, "the effective state is Deactivated, and the compare-and-set uses the stored Active")
	assert.Equal(t, "Destroyed", repo.object(key.ID).State)
}

func TestVerifyAllowedWhenDeactivated(t *testing.T) {
	svc, _, _, key := lifecycleKMS(t)
	_, err := svc.RevokeKey(ctx, cessation(key.ID))
	require.NoError(t, err)
	assert.NoError(t, verify(svc, key))
}

func TestVerifyRefusedWhenCompromised(t *testing.T) {
	svc, _, _, key := lifecycleKMS(t)
	_, err := svc.RevokeKey(ctx, compromised(byKey(key.ID)))
	require.NoError(t, err)
	assert.ErrorIs(t, verify(svc, key), errs.ErrKeyWrongState)
}

func TestSignConsumesUsageLimit(t *testing.T) {
	svc, repo, _, key := lifecycleKMS(t)
	repo.object(key.ID).UsageLimits = &kmip.UsageLimits{Total: 1, Count: 1, Unit: kmip.UnitObject}

	require.NoError(t, sign(svc, key))
	assert.ErrorIs(t, sign(svc, key), errs.ErrKeyUsageLimitExceeded)
	assert.EqualValues(t, 0, repo.object(key.ID).UsageLimits.Count)
}

func TestSignConsumesBytesOfTheMessage(t *testing.T) {
	svc, repo, _, key := lifecycleKMS(t)
	repo.object(key.ID).UsageLimits = &kmip.UsageLimits{Total: 10, Count: 10, Unit: kmip.UnitByte}
	require.NoError(t, sign(svc, key))
	assert.EqualValues(t, 10-len("lamassu"), repo.object(key.ID).UsageLimits.Count)
}

// Encrypt and Decrypt consume Byte units by the length of their input, like Sign by the message (C4 D12).
func TestGuardUseConsumesBytes(t *testing.T) {
	svc, repo, _, key := lifecycleKMS(t)
	backend := svc.(*KMSServiceBackend)
	o := repo.object(key.ID)
	o.UsageMask = int(kmip.UsageEncrypt | kmip.UsageDecrypt)
	o.UsageLimits = &kmip.UsageLimits{Total: 100, Count: 100, Unit: kmip.UnitByte}

	_, err := backend.guardUse(ctx, key.ID, kmip.OpEncrypt, 60)
	require.NoError(t, err)
	assert.EqualValues(t, 40, repo.object(key.ID).UsageLimits.Count)
	_, err = backend.guardUse(ctx, key.ID, kmip.OpDecrypt, 60)
	assert.ErrorIs(t, err, errs.ErrKeyUsageLimitExceeded)
}

func TestSignWithoutLimitsTakesNoLock(t *testing.T) {
	svc, repo, _, key := lifecycleKMS(t)
	require.NoError(t, sign(svc, key))
	assert.Zero(t, repo.consumeCalls)
}

func TestCheckDeniedMask(t *testing.T) {
	svc, _, _, key := lifecycleKMS(t)
	out, err := svc.CheckKey(ctx, services.CheckKeyInput{KeyActionInput: services.KeyActionInput{ObjectID: key.PublicKeyID},
		UsageMask: kmip.UsageSign})
	assert.ErrorIs(t, err, errs.ErrKeyUsageNotAllowed)
	require.NotNil(t, out)
	assert.Equal(t, key.PublicKeyID, out.ID)
	assert.Equal(t, kmip.UsageSign, out.DeniedUsageMask)
	assert.Nil(t, out.DeniedUsageLimitsCount)

	out, err = svc.CheckKey(ctx, services.CheckKeyInput{KeyActionInput: byKey(key.ID), UsageMask: kmip.UsageSign})
	require.NoError(t, err)
	assert.Equal(t, key.ID, out.ID)
	assert.Zero(t, out.DeniedUsageMask)
}

func TestCheckDeniedCount(t *testing.T) {
	svc, repo, _, key := lifecycleKMS(t)
	repo.object(key.ID).UsageLimits = &kmip.UsageLimits{Total: 5, Count: 2, Unit: kmip.UnitObject}
	three := int64(3)
	out, err := svc.CheckKey(ctx, services.CheckKeyInput{KeyActionInput: byKey(key.ID), UsageLimitsCount: &three})
	assert.ErrorIs(t, err, errs.ErrKeyUsageLimitExceeded)
	require.NotNil(t, out)
	assert.Equal(t, &three, out.DeniedUsageLimitsCount)
}
