package services

import (
	"context"
	"crypto"
	"crypto/x509"
	"io"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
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

// Deleting a CA deletes the key its certificate references, never another engine's copy of the same material.
func TestDeleteCAPrivateKeyDeletesOnlyTheReferencedKey(t *testing.T) {
	kms, repo, pub, e1, _ := certificateKeyWorld(t)
	logger := logrus.New()
	logger.SetOutput(io.Discard)
	svc := &CAServiceBackend{kmsService: kms, certStorage: &releaseKeyRepo{}, logger: logrus.NewEntry(logger)}
	ca := &models.CACertificate{ID: "ca-1", Certificate: models.Certificate{SerialNumber: "c-1", EngineID: "e1", KeyID: idTwo,
		Certificate: (*models.X509Certificate)(&x509.Certificate{PublicKey: pub})}}

	svc.deleteCAPrivateKey(context.Background(), ca, []string{"c-1"}, logrus.NewEntry(logger))
	assert.NotContains(t, repo.rows, idOne, "the referenced pair is deleted")
	assert.Contains(t, repo.rows, idThree, "the copy in e1 is not the certificate's key")
	assert.NotContains(t, e1.calls, "Destroy")
}
