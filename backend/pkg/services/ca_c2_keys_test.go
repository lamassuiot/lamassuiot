package services

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"testing"
	"time"

	"github.com/go-playground/validator/v10"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	coreservices "github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A root CA takes its SKI from the digest of its public key, not from the engine's reference to the key, which a
// native engine sets to an ARN or a label (C2, "SKI from digest").
func TestCreateRootCAUsesKeyDigestAsSKI(t *testing.T) {
	previous := caValidator
	caValidator = validator.New()
	t.Cleanup(func() { caValidator = previous })

	svc, _ := newImportCAService(t)
	svc.vaServerDomains = []string{"va.example.com"}
	svc.service = &caIDProfileService{}
	key := newECKey(t)
	svc.kmsService = &caIDKMS{importCAKMS: importCAKMS{}, key: key}

	ca, err := svc.CreateCA(context.Background(), coreservices.CreateCAInput{
		Subject: models.Subject{CommonName: "root"}, ProfileID: "profile",
		KeyMetadata:  models.KeyMetadata{Type: models.KeyType(x509.ECDSA), Bits: 256},
		CAExpiration: models.Validity{Type: models.Duration, Duration: models.TimeDuration(time.Hour)},
	})
	require.NoError(t, err)

	_, digest := storedPublicKey(t, key)
	raw, err := hex.DecodeString(digest)
	require.NoError(t, err)
	assert.Equal(t, raw, ca.Certificate.Certificate.SubjectKeyId)
	assert.Equal(t, raw, ca.Certificate.Certificate.AuthorityKeyId)
	assert.Equal(t, digest, ca.Certificate.SubjectKeyID)
	assert.Equal(t, idOne, ca.Certificate.KeyID, "the certificate references the key by its id")
	assert.Equal(t, "e1", ca.Certificate.EngineID)
}

// A certificate keeps referencing the public object of its key after the private key is re-imported, which makes the
// pair a row under the private object's id: the signer finds the pair by public key and signs (C2 decision 12).
func TestCertificateSignerAfterPairCompletion(t *testing.T) {
	ctx := context.Background()
	key := newECKey(t)
	pub, digest := storedPublicKey(t, key)
	repo := newMemKMSRepo()
	repo.add(&models.Key{ID: idOne, Digest: digest, PublicKey: pub, Algorithm: "ECDSA", Size: 256})
	kms := newTestKMSWith(t, repo, namedEngine{"e1", newSpyBackendEngine()})

	_, err := kms.ImportKey(ctx, coreservices.ImportKeyInput{PrivateKey: key, EngineID: "e1"})
	require.NoError(t, err)

	cert := &models.Certificate{KeyID: idOne, Certificate: (*models.X509Certificate)(&x509.Certificate{PublicKey: &key.PublicKey})}
	signer := NewCertificateSigner(ctx, cert, kms, kmip.UsageCertificateSign)
	sum := sha256.Sum256([]byte("tbs"))
	signature, err := signer.Sign(rand.Reader, sum[:], crypto.SHA256)
	require.NoError(t, err)
	assert.True(t, ecdsa.VerifyASN1(&key.PublicKey, sum[:], signature))
}
