package ca

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/assemblers/tests"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/keypolicy"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func strictCryptoPolicy() config.CryptoPolicy {
	strict := keypolicy.DefaultRestricted()
	return config.CryptoPolicy{RestrictedAlgorithms: &strict}
}

// newPolicyCA creates, on server, an issuance profile (with cryptoProfileID, may be nil) and a root CA with key spec.
func newPolicyCA(t *testing.T, ca services.CAService, keyType x509.PublicKeyAlgorithm, bits int, cryptoProfileID *string) (*models.CACertificate, error) {
	t.Helper()
	profile, err := ca.CreateIssuanceProfile(context.Background(), services.CreateIssuanceProfileInput{Profile: models.IssuanceProfile{
		Validity: models.Validity{Type: models.Duration, Duration: models.TimeDuration(time.Hour)}, CryptoProfileID: cryptoProfileID}})
	require.NoError(t, err)
	return ca.CreateCA(context.Background(), services.CreateCAInput{
		KeyMetadata:  models.KeyMetadata{Type: models.KeyType(keyType), Bits: bits},
		Subject:      models.Subject{CommonName: "policy-ca-" + time.Now().Format("150405.000000")},
		CAExpiration: models.Validity{Type: models.Duration, Duration: models.TimeDuration(24 * time.Hour)},
		ProfileID:    profile.ID,
	})
}

func ecCSR(t *testing.T, curve elliptic.Curve) *models.X509CertificateRequest {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)
	csr, err := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "device"}, key)
	require.NoError(t, err)
	return (*models.X509CertificateRequest)(csr)
}

func TestCryptoPolicyOnIssuance(t *testing.T) {
	server, err := tests.TestServiceBuilder{}.WithDatabase("ca", "kms").WithKMSCryptoPolicy(strictCryptoPolicy()).Build(t)
	require.NoError(t, err)
	caSDK := server.CA.HttpCASDK
	ctx := context.Background()

	_, err = newPolicyCA(t, caSDK, x509.RSA, 2048, nil)
	assert.True(t, errors.Is(err, errs.ErrCryptoPolicyViolation), "root CA RSA-2048: %v", err)

	ca, err := newPolicyCA(t, caSDK, x509.ECDSA, 384, nil)
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"compliant": true}, ca.Metadata[models.CryptoMarkSystemCompliantKey])
	assert.Equal(t, map[string]any{"compliant": true}, ca.Certificate.Metadata[models.CryptoMarkSystemCompliantKey])

	_, err = caSDK.SignCertificate(ctx, services.SignCertificateInput{CAID: ca.ID, CertRequest: ecCSR(t, elliptic.P256())})
	require.Error(t, err)
	assert.True(t, errors.Is(err, errs.ErrCryptoPolicyViolation), "P-256 CSR: %v", err)

	cert, err := caSDK.SignCertificate(ctx, services.SignCertificateInput{CAID: ca.ID, CertRequest: ecCSR(t, elliptic.P384())})
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"compliant": true}, cert.Metadata[models.CryptoMarkSystemCompliantKey])
	assert.NotContains(t, cert.Metadata, models.CryptoMarkDeprecatedKey)

	p521, err := server.KMS.Service.CreateCryptoProfile(ctx, services.CreateCryptoProfileInput{Name: "p521",
		AllowedAlgorithms: []models.AlgorithmRule{{Algorithm: "ECDSA", MinSize: 521}}})
	require.NoError(t, err)
	strictProfile, err := caSDK.CreateIssuanceProfile(ctx, services.CreateIssuanceProfileInput{Profile: models.IssuanceProfile{
		Validity: models.Validity{Type: models.Duration, Duration: models.TimeDuration(time.Hour)}, CryptoProfileID: &p521.ID}})
	require.NoError(t, err)
	_, err = caSDK.SignCertificate(ctx, services.SignCertificateInput{CAID: ca.ID, CertRequest: ecCSR(t, elliptic.P384()),
		IssuanceProfileID: strictProfile.ID})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not allowed by crypto profile p521")

	_, err = caSDK.CreateCertificate(ctx, services.CreateCertificateInput{CAID: ca.ID,
		KeySpec: services.CertificateKeySpec{Type: models.KeyType(x509.RSA), Bits: 2048}, Subject: models.Subject{CommonName: "gen"}})
	assert.True(t, errors.Is(err, errs.ErrCryptoPolicyViolation), "generated RSA-2048: %v", err)
}

// Renewing a CA with a key the system policy now restricts is refused (decided: renewal is blocked).
func TestCryptoPolicyBlocksReissueWithARestrictedKey(t *testing.T) {
	server, err := tests.TestServiceBuilder{}.WithDatabase("ca", "kms").Build(t)
	require.NoError(t, err)
	ca, err := newPolicyCA(t, server.CA.HttpCASDK, x509.RSA, 2048, nil)
	require.NoError(t, err)
	dep, ok := ca.Certificate.Metadata[models.CryptoMarkDeprecatedKey].(map[string]any)
	require.True(t, ok, "RSA-2048 is deprecated by the v4 baseline: %v", ca.Certificate.Metadata)
	assert.Equal(t, "RSA below 3072", dep["violates"])

	engines := *server.CryptoEngines
	engines.Policy = strictCryptoPolicy()
	kms, err := tests.BuildKMSTestServer(server.Storage, &engines, server.EventBus, false, false)
	require.NoError(t, err)
	caSrv, err := tests.BuildCATestServer(server.Storage, server.EventBus, false, false, *kms)
	require.NoError(t, err)

	_, err = caSrv.HttpCASDK.ReissueCA(context.Background(), services.ReissueCAInput{CAID: ca.ID})
	require.Error(t, err)
	assert.True(t, errors.Is(err, errs.ErrCryptoPolicyViolation), "reissue with RSA-2048: %v", err)
}

func TestCryptoPolicyMarksImportedCertificates(t *testing.T) {
	require.NoError(t, serverTest.BeforeEach())
	key, err := chelpers.GenerateRSAKey(2048)
	require.NoError(t, err)
	cert, err := chelpers.GenerateSelfSignedCertificate(key, "imported")
	require.NoError(t, err)
	stored, err := serverTest.CA.HttpCASDK.ImportCertificate(context.Background(), services.ImportCertificateInput{
		Certificate: (*models.X509Certificate)(cert), Metadata: map[string]any{"owner": "ops"}})
	require.NoError(t, err)
	assert.Contains(t, stored.Metadata, models.CryptoMarkDeprecatedKey)
	assert.Equal(t, map[string]any{"compliant": true}, stored.Metadata[models.CryptoMarkSystemCompliantKey])
	assert.Equal(t, "ops", stored.Metadata["owner"])
}

// The KMS applies only the system policy to key creation: the CA checks its crypto profile itself, before asking the KMS
// for a key, so a refused spec leaves no key behind.
func TestCryptoProfileRefusesNewKeySpecBeforeTheKMSGeneratesIt(t *testing.T) {
	server, err := tests.TestServiceBuilder{}.WithDatabase("ca", "kms").Build(t) // no system restriction
	require.NoError(t, err)
	ctx := context.Background()
	p521, err := server.KMS.Service.CreateCryptoProfile(ctx, services.CreateCryptoProfileInput{Name: "p521",
		AllowedAlgorithms: []models.AlgorithmRule{{Algorithm: "ECDSA", MinSize: 521}}})
	require.NoError(t, err)

	countKeys := func() int {
		n := 0
		_, err := server.KMS.HttpKMSSDK.GetKeys(ctx, services.GetKeysInput{ListInput: resources.ListInput[models.Key]{
			ExhaustiveRun: true, ApplyFunc: func(models.Key) { n++ }}})
		require.NoError(t, err)
		return n
	}
	before := countKeys()

	// The key of a CA follows the crypto profile of its CA issuance profile.
	newCA := func(bits int) (*models.CACertificate, error) {
		caProfile, err := server.CA.HttpCASDK.CreateIssuanceProfile(ctx, services.CreateIssuanceProfileInput{Profile: models.IssuanceProfile{
			Validity: models.Validity{Type: models.Duration, Duration: models.TimeDuration(time.Hour)}, SignAsCA: true, CryptoProfileID: &p521.ID}})
		require.NoError(t, err)
		return server.CA.HttpCASDK.CreateCA(ctx, services.CreateCAInput{
			KeyMetadata:         models.KeyMetadata{Type: models.KeyType(x509.ECDSA), Bits: bits},
			Subject:             models.Subject{CommonName: fmt.Sprintf("profile-ca-%d", bits)},
			CAExpiration:        models.Validity{Type: models.Duration, Duration: models.TimeDuration(24 * time.Hour)},
			ProfileID:           caProfile.ID,
			CAIssuanceProfileID: caProfile.ID,
		})
	}
	_, err = newCA(384)
	require.Error(t, err)
	assert.True(t, errors.Is(err, errs.ErrCryptoPolicyViolation), "CreateCA P-384 under a P-521 profile: %v", err)
	assert.Contains(t, err.Error(), "not allowed by crypto profile p521")
	assert.Equal(t, before, countKeys(), "no key generated for the refused CA")

	ca, err := newCA(521)
	require.NoError(t, err, "P-521 satisfies the profile")
	afterCA := countKeys()

	strictProfile, err := server.CA.HttpCASDK.CreateIssuanceProfile(ctx, services.CreateIssuanceProfileInput{Profile: models.IssuanceProfile{
		Validity: models.Validity{Type: models.Duration, Duration: models.TimeDuration(time.Hour)}, CryptoProfileID: &p521.ID}})
	require.NoError(t, err)
	_, err = server.CA.HttpCASDK.CreateCertificate(ctx, services.CreateCertificateInput{CAID: ca.ID, IssuanceProfileID: strictProfile.ID,
		KeySpec: services.CertificateKeySpec{Type: models.KeyType(x509.ECDSA), Bits: 384}, Subject: models.Subject{CommonName: "gen"}})
	require.Error(t, err)
	assert.True(t, errors.Is(err, errs.ErrCryptoPolicyViolation), "CreateCertificate P-384 under a P-521 profile: %v", err)
	assert.Equal(t, afterCA, countKeys(), "no key generated for the refused certificate")
}
