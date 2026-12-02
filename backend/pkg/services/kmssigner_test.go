package services

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/go-playground/validator/v10"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	coreservices "github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ocsp"
)

// usageKMS signs with one software key and records the purpose of every signature it is asked for.
type usageKMS struct {
	coreservices.KMSService
	key    *ecdsa.PrivateKey
	usages []kmip.UsageMask
}

func (k *usageKMS) GetKey(context.Context, coreservices.GetKeyInput) (*models.Key, error) {
	der, _ := x509.MarshalPKIXPublicKey(&k.key.PublicKey)
	return &models.Key{ID: idOne, EngineID: "e1", HasPrivateKey: true, Algorithm: x509.ECDSA.String(),
		PublicKey: base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}, nil
}

func (k *usageKMS) SignMessage(_ context.Context, in coreservices.SignMessageInput) (*models.MessageSignature, error) {
	k.usages = append(k.usages, in.Usage)
	sig, err := ecdsa.SignASN1(rand.Reader, k.key, in.Message)
	return &models.MessageSignature{Signature: sig}, err
}

func TestKMSCryptoSignerPassesUsage(t *testing.T) {
	kms := &usageKMS{key: newECKey(t)}
	key, _ := kms.GetKey(context.Background(), coreservices.GetKeyInput{})
	sum := sha256.Sum256([]byte("tbs"))
	_, err := NewKMSCryptoSigner(context.Background(), *key, kms, kmip.UsageCRLSign).Sign(rand.Reader, sum[:], crypto.SHA256)
	require.NoError(t, err)
	assert.Equal(t, []kmip.UsageMask{kmip.UsageCRLSign}, kms.usages)
}

func TestCertificateSignerPassesUsage(t *testing.T) {
	kms := &usageKMS{key: newECKey(t)}
	cert := &models.Certificate{KeyID: idOne, Certificate: (*models.X509Certificate)(&x509.Certificate{PublicKey: &kms.key.PublicKey})}
	sum := sha256.Sum256([]byte("tbs"))
	_, err := NewCertificateSigner(context.Background(), cert, kms, kmip.UsageCertificateSign).Sign(rand.Reader, sum[:], crypto.SHA256)
	require.NoError(t, err)
	assert.Equal(t, []kmip.UsageMask{kmip.UsageCertificateSign}, kms.usages)
}

// D1: the CA asks for CertificateSign when it signs a certificate, here its own root certificate.
func TestCreateRootCASignsForCertificateSign(t *testing.T) {
	previous := caValidator
	caValidator = validator.New()
	t.Cleanup(func() { caValidator = previous })

	svc, _ := newImportCAService(t)
	svc.vaServerDomains = []string{"va.example.com"}
	svc.service = &caIDProfileService{}
	kms := &caIDKMS{importCAKMS: importCAKMS{}, key: newECKey(t)}
	svc.kmsService = kms

	_, err := svc.CreateCA(context.Background(), coreservices.CreateCAInput{
		Subject: models.Subject{CommonName: "root"}, ProfileID: "profile",
		KeyMetadata:  models.KeyMetadata{Type: models.KeyType(x509.ECDSA), Bits: 256},
		CAExpiration: models.Validity{Type: models.Duration, Duration: models.TimeDuration(time.Hour)},
	})
	require.NoError(t, err)
	require.NotEmpty(t, kms.usages)
	for _, u := range kms.usages {
		assert.Equal(t, kmip.UsageCertificateSign, u)
	}
}

// D1: CRLs are signed for CRLSign, so a key restricted to it still issues the final CRL.
func TestCRLIsSignedForCRLSign(t *testing.T) {
	f := newCRLFixture(t)
	f.lifecycleCA("ca-a", models.StatusActive, 0)
	_, err := f.svc.CalculateCRL(context.Background(), coreservices.CalculateCRLInput{CAID: "ca-a"})
	require.NoError(t, err)
	require.NotEmpty(t, f.usages)
	for _, u := range f.usages {
		assert.Equal(t, kmip.UsageCRLSign, u)
	}
}

type ocspCA struct {
	coreservices.CAService
	ca   *models.CACertificate
	leaf *models.Certificate
}

func (c ocspCA) GetCertificateBySerialNumber(context.Context, coreservices.GetCertificatesBySerialNumberInput) (*models.Certificate, error) {
	return c.leaf, nil
}

func (c ocspCA) GetCAByID(context.Context, coreservices.GetCAByIDInput) (*models.CACertificate, error) {
	return c.ca, nil
}

// D1: OCSP responses are plain signatures (Sign): a key restricted to CRLSign stops answering OCSP.
func TestOCSPResponseIsSignedForSign(t *testing.T) {
	kms := &usageKMS{key: newECKey(t)}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &kms.key.PublicKey, kms.key)
	require.NoError(t, err)
	parsed, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	ca := &models.CACertificate{ID: "ca-1", Certificate: models.Certificate{KeyID: idOne, EngineID: "e1",
		Certificate: (*models.X509Certificate)(parsed)}}
	leaf := &models.Certificate{Status: models.StatusActive, IssuerCAMetadata: models.IssuerCAMetadata{ID: "ca-1"}}

	responder := NewOCSPService(OCSPServiceBuilder{Logger: discardLogger(), CAClient: ocspCA{ca: ca, leaf: leaf}, KMSClient: kms})
	_, err = responder.Verify(context.Background(), &ocsp.Request{SerialNumber: big.NewInt(2), HashAlgorithm: crypto.SHA256})
	require.NoError(t, err)
	assert.Equal(t, []kmip.UsageMask{kmip.UsageSign}, kms.usages)
}
