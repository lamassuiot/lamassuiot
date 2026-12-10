package x509engines

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type refusingPolicy struct {
	calls     int
	profileID *string
	pub       crypto.PublicKey
}

var errRefused = errors.New("refused by the key policy")

func (p *refusingPolicy) Check(_ context.Context, pub crypto.PublicKey, profileID *string) error {
	p.calls++
	p.pub, p.profileID = pub, profileID
	return errRefused
}

func TestSignCertificateRequestAsksTheKeyPolicy(t *testing.T) {
	caKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "leaf"}}, leafKey)
	require.NoError(t, err)
	csr, err := x509.ParseCertificateRequest(csrDER)
	require.NoError(t, err)

	policy := &refusingPolicy{}
	engine := NewX509Engine(logrus.NewEntry(logrus.New()), nil, nil).WithKeyPolicy(policy)
	profileID := "iot"
	profile := models.IssuanceProfile{Validity: models.Validity{Type: models.Duration, Duration: models.TimeDuration(time.Hour)},
		CryptoProfileID: &profileID}

	cert, err := engine.SignCertificateRequest(context.Background(), csr, &x509.Certificate{}, "ca", caKey, profile)
	assert.ErrorIs(t, err, errRefused)
	assert.Nil(t, cert, "nothing is signed")
	assert.Equal(t, 1, policy.calls)
	require.NotNil(t, policy.profileID)
	assert.Equal(t, "iot", *policy.profileID)
	assert.True(t, leafKey.PublicKey.Equal(policy.pub))

	root, err := engine.CreateRootCA(context.Background(), caKey, "kid", "ca", models.Subject{CommonName: "root"},
		models.Validity{Type: models.Duration, Duration: models.TimeDuration(time.Hour)}, profile)
	assert.ErrorIs(t, err, errRefused)
	assert.Nil(t, root)
	assert.Equal(t, 2, policy.calls)
}
