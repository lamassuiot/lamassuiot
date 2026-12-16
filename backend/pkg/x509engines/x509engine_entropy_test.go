package x509engines

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/entropy"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

// constantSource yields the same bytes forever: anything that draws from it becomes deterministic,
// which makes a stray crypto/rand call observable.
type constantSource struct{}

func (constantSource) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = 0x5A
	}
	return len(b), nil
}

// errorSource always fails when reading entropy: it allows testing error cases
type errorSource struct{}

func (errorSource) Read(b []byte) (int, error) {
	return 0, fmt.Errorf("failed entropy read")
}

func TestSerialNumbersComeFromTheConfiguredEntropySource(t *testing.T) {
	ctx := context.Background()
	engine := NewX509Engine(logrus.NewEntry(logrus.New()), nil, nil)
	subject := models.Subject{CommonName: "entropy-ca"}
	validity := models.Validity{Type: models.Duration, Duration: models.TimeDuration(time.Hour)}
	profile := engine.GetDefaultCAIssuanceProfile(ctx, validity)

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	defer entropy.SetSource(constantSource{})()

	root1, err := engine.CreateRootCA(ctx, caKey, "k", "ca-1", subject, validity, profile)
	require.NoError(t, err)
	root2, err := engine.CreateRootCA(ctx, caKey, "k", "ca-2", subject, validity, profile)
	require.NoError(t, err)
	require.Zero(t, root1.SerialNumber.Cmp(root2.SerialNumber), "root CA serial must be drawn from the entropy source")

	csr, err := engine.GenerateCertificateRequest(ctx, leafKey, models.Subject{CommonName: "leaf"})
	require.NoError(t, err)

	leaf1, err := engine.SignCertificateRequest(ctx, csr, root1, "ca-1", caKey, profile)
	require.NoError(t, err)
	leaf2, err := engine.SignCertificateRequest(ctx, csr, root1, "ca-1", caKey, profile)
	require.NoError(t, err)
	require.Zero(t, leaf1.SerialNumber.Cmp(leaf2.SerialNumber), "leaf serial must be drawn from the entropy source")
}

func TestEntropyErrorsStopsRootCaCreation(t *testing.T) {
	ctx := context.Background()
	engine := NewX509Engine(logrus.NewEntry(logrus.New()), nil, nil)
	subject := models.Subject{CommonName: "entropy-ca"}
	validity := models.Validity{Type: models.Duration, Duration: models.TimeDuration(time.Hour)}
	profile := engine.GetDefaultCAIssuanceProfile(ctx, validity)

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	// Creation of the CA should fail, since the SerialNumber's entropy consumption will return an error
	defer entropy.SetSource(errorSource{})()
	root, err := engine.CreateRootCA(ctx, caKey, "k", "ca", subject, validity, profile)
	require.Error(t, err)
	require.Nil(t, root)
}

func TestEntropyErrorsStopsCertificateSigning(t *testing.T) {
	ctx := context.Background()
	engine := NewX509Engine(logrus.NewEntry(logrus.New()), nil, nil)
	subject := models.Subject{CommonName: "entropy-ca"}
	validity := models.Validity{Type: models.Duration, Duration: models.TimeDuration(time.Hour)}
	profile := engine.GetDefaultCAIssuanceProfile(ctx, validity)

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	root, err := engine.CreateRootCA(ctx, caKey, "k", "ca", subject, validity, profile)
	require.NoError(t, err)

	csr, err := engine.GenerateCertificateRequest(ctx, leafKey, models.Subject{CommonName: "leaf"})
	require.NoError(t, err)

	// Entropy consumtion error should not allow the certificate to be created
	defer entropy.SetSource(errorSource{})()
	leaf, err := engine.SignCertificateRequest(ctx, csr, root, "ca-1", caKey, profile)
	require.Error(t, err)
	require.Nil(t, leaf)
}
