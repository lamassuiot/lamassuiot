package services

import (
	"context"
	"crypto"
	"crypto/x509"
	"io"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	coreservices "github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// releaseKeyRepo records which certificates release their key.
type releaseKeyRepo struct {
	storage.CertificatesRepo
	released []string
}

func (r *releaseKeyRepo) ReleaseKey(_ context.Context, serials []string) error {
	r.released = append(r.released, serials...)
	return nil
}

// certificateKeyWorld: the key of a certificate is the pair completed in e2 (the certificate references its public
// half, which is not a REST row), and e1 holds an unrelated copy of the same key material.
func certificateKeyWorld(t *testing.T) (coreservices.KMSService, *memKMSRepo, crypto.PublicKey, *spyBackendEngine, *spyBackendEngine) {
	t.Helper()
	key := newECKey(t)
	pub, digest := storedPublicKey(t, key)
	repo := newMemKMSRepo()
	repo.add(&models.Key{ID: idOne, PublicKeyID: idTwo, Digest: digest, PublicKey: pub, EngineID: "e2", EngineKeyID: "pair",
		HasPrivateKey: true, Algorithm: "ECDSA", Size: 256})
	repo.add(&models.Key{ID: idThree, Digest: digest, PublicKey: pub, EngineID: "e1", EngineKeyID: digest,
		HasPrivateKey: true, Algorithm: "ECDSA", Size: 256})
	repo.add(&models.Key{ID: idFour, Digest: "other", PublicKey: pub, Algorithm: "ECDSA", Size: 256}) // public-only
	e1, e2 := newSpyBackendEngine(), newSpyBackendEngine()
	e1.keys[digest], e2.keys["pair"] = key, key
	return newTestKMSWith(t, repo, namedEngine{"e1", e1}, namedEngine{"e2", e2}), repo, &key.PublicKey, e1, e2
}

func TestCertificateKeyIsTheKeyTheCertificateReferences(t *testing.T) {
	ctx := context.Background()
	kms, _, pub, _, _ := certificateKeyWorld(t)

	key, err := certificateKey(ctx, kms, pub, "e1", idTwo)
	require.NoError(t, err)
	assert.Equal(t, idOne, key.ID, "the pair whose public half the certificate references, not the copy of its engine")

	key, err = certificateKey(ctx, kms, pub, "e1", idFour)
	require.NoError(t, err)
	assert.Equal(t, idFour, key.ID, "a key with its public key only is the certificate's key too")
}

// Deleting a CA retires the key its certificate references (D9): deactivated, then destroyed, the row kept; never
// another engine's copy of the same material.
func TestDeleteCARetiresKey(t *testing.T) {
	kms, repo, pub, e1, e2 := certificateKeyWorld(t)
	svc, ca := retireFixture(kms, pub)

	svc.retireCAKey(context.Background(), ca, []string{"c-1"}, discardLogger())
	require.Contains(t, repo.rows, idOne, "the row stays")
	assert.Equal(t, "Destroyed", repo.rows[idOne].State)
	assert.Equal(t, "Destroyed", repo.object(idTwo).State)
	assert.Contains(t, e2.calls, "Destroy")
	assert.NotContains(t, e1.calls, "Destroy", "the copy in e1 is not the certificate's key")
	assert.Equal(t, "Active", repo.rows[idThree].State)
}

func TestDeleteCAKeyInUseKeepsKey(t *testing.T) {
	kms, repo, pub, _, e2 := certificateKeyWorld(t)
	repo.inUse[idTwo] = "certificate other"
	svc, ca := retireFixture(kms, pub)

	svc.retireCAKey(context.Background(), ca, []string{"c-1"}, discardLogger())
	assert.Equal(t, "Active", repo.rows[idOne].State)
	assert.NotContains(t, e2.calls, "Destroy")
}

func TestDeleteCACompromisedKeyOnlyDestroyed(t *testing.T) {
	kms, repo, pub, _, e2 := certificateKeyWorld(t)
	_, err := kms.RevokeKey(context.Background(), coreservices.RevokeKeyInput{
		KeyActionInput: coreservices.KeyActionInput{Identifier: idOne}, Reason: kmip.RevocationKeyCompromise})
	require.NoError(t, err)
	svc, ca := retireFixture(kms, pub)

	svc.retireCAKey(context.Background(), ca, []string{"c-1"}, discardLogger())
	assert.Equal(t, "DestroyedCompromised", repo.rows[idOne].State)
	assert.Contains(t, e2.calls, "Destroy")
}

func retireFixture(kms coreservices.KMSService, pub crypto.PublicKey) (*CAServiceBackend, *models.CACertificate) {
	svc := &CAServiceBackend{kmsService: kms, certStorage: &releaseKeyRepo{}, logger: discardLogger()}
	ca := &models.CACertificate{ID: "ca-1", Certificate: models.Certificate{SerialNumber: "c-1", EngineID: "e1", KeyID: idTwo,
		Certificate: (*models.X509Certificate)(&x509.Certificate{PublicKey: pub})}}
	return svc, ca
}

func discardLogger() *logrus.Entry {
	logger := logrus.New()
	logger.SetOutput(io.Discard)
	return logrus.NewEntry(logger)
}
