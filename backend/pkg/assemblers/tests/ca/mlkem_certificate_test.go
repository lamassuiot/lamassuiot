package ca

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
)

func TestCreateMLKEMCertificate(t *testing.T) {
	if err := serverTest.BeforeEach(); err != nil {
		t.Fatalf("BeforeEach failed: %s", err)
	}

	ctx := context.Background()
	caSDK := serverTest.CA.HttpCASDK
	kmsSDK := serverTest.KMS.HttpKMSSDK

	profile, err := serverTest.CA.Service.CreateIssuanceProfile(ctx, services.CreateIssuanceProfileInput{
		Profile: models.IssuanceProfile{
			Validity:           models.Validity{Type: models.Duration, Duration: models.TimeDuration(12 * time.Hour)},
			RelatedCertificate: models.IssuanceProfileRelatedCertificate{AllowedHosts: []string{}},
		},
	})
	if err != nil {
		t.Fatalf("could not create issuance profile: %s", err)
	}

	newCA := func(t *testing.T, keyType x509.PublicKeyAlgorithm, bits int) *models.CACertificate {
		t.Helper()
		ca, err := serverTest.CA.Service.CreateCA(ctx, services.CreateCAInput{
			KeyMetadata:  models.KeyMetadata{Type: models.KeyType(keyType), Bits: bits},
			Subject:      models.Subject{CommonName: "MLKEM-Issuer-CA"},
			CAExpiration: models.Validity{Type: models.Duration, Duration: models.TimeDuration(24 * time.Hour)},
			ProfileID:    profile.ID,
		})
		if err != nil {
			t.Fatalf("could not create CA: %s", err)
		}
		return ca
	}

	check := func(t *testing.T, cert *models.Certificate, bits int, cn string) {
		t.Helper()
		c := (*x509.Certificate)(cert.Certificate)
		if c.PublicKeyAlgorithm != x509.MLKEM {
			t.Fatalf("expected ML-KEM public key algorithm, got %v", c.PublicKeyAlgorithm)
		}
		switch c.PublicKey.(type) {
		case *mlkem.EncapsulationKey768:
			if bits != 768 {
				t.Fatalf("expected %d public key, got 768", bits)
			}
		case *mlkem.EncapsulationKey1024:
			if bits != 1024 {
				t.Fatalf("expected %d public key, got 1024", bits)
			}
		default:
			t.Fatalf("unexpected public key type %T", c.PublicKey)
		}
		if c.KeyUsage != x509.KeyUsageKeyEncipherment {
			t.Fatalf("expected keyEncipherment only, got %v", c.KeyUsage)
		}
		if c.IsCA {
			t.Fatal("certificate must not be a CA")
		}
		if c.Subject.CommonName != cn {
			t.Fatalf("expected CN %s, got %s", cn, c.Subject.CommonName)
		}
		if cert.Type != models.CertificateTypeManaged {
			t.Fatalf("expected managed certificate, got %s", cert.Type)
		}
	}

	for _, issuer := range []struct {
		name string
		alg  x509.PublicKeyAlgorithm
		bits int
	}{
		{"RSA", x509.RSA, 2048},
		{"MLDSA", x509.MLDSA, 65},
	} {
		for _, bits := range []int{768, 1024} {
			t.Run(fmt.Sprintf("OK/Generate-%s-%d", issuer.name, bits), func(t *testing.T) {
				ca := newCA(t, issuer.alg, issuer.bits)
				cert, err := caSDK.CreateCertificate(ctx, services.CreateCertificateInput{
					CAID:    ca.ID,
					KeySpec: services.CertificateKeySpec{Type: models.KeyType(x509.MLKEM), Bits: bits},
					Subject: models.Subject{CommonName: "kem-cert"},
				})
				if err != nil {
					t.Fatalf("could not create certificate: %s", err)
				}
				check(t, cert, bits, "kem-cert")

				if err := (*x509.Certificate)(cert.Certificate).CheckSignatureFrom((*x509.Certificate)(ca.Certificate.Certificate)); err != nil {
					t.Fatalf("certificate not signed by the CA: %s", err)
				}

				enc, err := kmsSDK.EncapsulateKey(ctx, services.EncapsulateKeyInput{Identifier: cert.SubjectKeyID})
				if err != nil {
					t.Fatalf("could not encapsulate with certificate key: %s", err)
				}
				dec, err := kmsSDK.DecapsulateKey(ctx, services.DecapsulateKeyInput{Identifier: cert.SubjectKeyID, Ciphertext: enc.Ciphertext})
				if err != nil {
					t.Fatalf("could not decapsulate: %s", err)
				}
				if string(dec.SharedKey) != string(enc.SharedKey) {
					t.Fatal("shared keys differ")
				}
			})
		}
	}

	t.Run("OK/ReuseExistingKey", func(t *testing.T) {
		ca := newCA(t, x509.RSA, 2048)
		key, err := kmsSDK.CreateKey(ctx, services.CreateKeyInput{Algorithm: "ML-KEM", Size: 768, Name: "kem-reuse"})
		if err != nil {
			t.Fatalf("could not create key: %s", err)
		}
		cert, err := caSDK.CreateCertificate(ctx, services.CreateCertificateInput{
			CAID:    ca.ID,
			KeySpec: services.CertificateKeySpec{KeyIdentifier: key.KeyID},
			Subject: models.Subject{CommonName: "kem-reuse-cert"},
		})
		if err != nil {
			t.Fatalf("could not create certificate: %s", err)
		}
		check(t, cert, 768, "kem-reuse-cert")
		if cert.SubjectKeyID != key.KeyID {
			t.Fatalf("expected subject key id %s, got %s", key.KeyID, cert.SubjectKeyID)
		}
	})

	t.Run("OK/KeyUsageForcedByProfile", func(t *testing.T) {
		ca := newCA(t, x509.RSA, 2048)
		cert, err := caSDK.CreateCertificate(ctx, services.CreateCertificateInput{
			CAID:    ca.ID,
			KeySpec: services.CertificateKeySpec{Type: models.KeyType(x509.MLKEM), Bits: 768},
			Subject: models.Subject{CommonName: "kem-forced-ku"},
			IssuanceProfile: &models.IssuanceProfile{
				Validity:     models.Validity{Type: models.Duration, Duration: models.TimeDuration(time.Hour)},
				HonorSubject: true,
				KeyUsage:     models.X509KeyUsage(x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign),
			},
		})
		if err != nil {
			t.Fatalf("could not create certificate: %s", err)
		}
		check(t, cert, 768, "kem-forced-ku")
	})

	t.Run("ERR/CreateCAWithKEMKey", func(t *testing.T) {
		_, err := serverTest.CA.Service.CreateCA(ctx, services.CreateCAInput{
			KeyMetadata:  models.KeyMetadata{Type: models.KeyType(x509.MLKEM), Bits: 768},
			Subject:      models.Subject{CommonName: "kem-ca"},
			CAExpiration: models.Validity{Type: models.Duration, Duration: models.TimeDuration(time.Hour)},
			ProfileID:    profile.ID,
		})
		if !errors.Is(err, errs.ErrValidateBadRequest) {
			t.Fatalf("expected ErrValidateBadRequest, got: %v", err)
		}
	})

	t.Run("ERR/CreateCAWithExistingKEMKey", func(t *testing.T) {
		key, err := kmsSDK.CreateKey(ctx, services.CreateKeyInput{Algorithm: "ML-KEM", Size: 768, Name: "kem-for-ca"})
		if err != nil {
			t.Fatalf("could not create key: %s", err)
		}
		_, err = serverTest.CA.Service.CreateCA(ctx, services.CreateCAInput{
			KeyMetadata:  models.KeyMetadata{KeyID: key.KeyID},
			Subject:      models.Subject{CommonName: "kem-ca"},
			CAExpiration: models.Validity{Type: models.Duration, Duration: models.TimeDuration(time.Hour)},
			ProfileID:    profile.ID,
		})
		if !errors.Is(err, errs.ErrValidateBadRequest) {
			t.Fatalf("expected ErrValidateBadRequest, got: %v", err)
		}
	})

	t.Run("ERR/ImportCAWithKEMKey", func(t *testing.T) {
		ca := newCA(t, x509.RSA, 2048)
		k, err := mlkem.GenerateKey768()
		if err != nil {
			t.Fatal(err)
		}
		_, err = serverTest.CA.Service.ImportCA(ctx, services.ImportCAInput{
			CACertificate: ca.Certificate.Certificate,
			Key:           k,
			ProfileID:     profile.ID,
		})
		if !errors.Is(err, errs.ErrValidateBadRequest) {
			t.Fatalf("expected ErrValidateBadRequest, got: %v", err)
		}
	})

	t.Run("OK/ImportKEMCertificate", func(t *testing.T) {
		issuer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		kemKey, err := mlkem.GenerateKey768()
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(4242),
			Subject:      pkix.Name{CommonName: "imported-kem"},
			NotBefore:    time.Now(),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageKeyEncipherment,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, kemKey.EncapsulationKey(), issuer)
		if err != nil {
			t.Fatalf("could not create certificate: %s", err)
		}
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("could not parse certificate: %s", err)
		}

		cert, err := caSDK.ImportCertificate(ctx, services.ImportCertificateInput{Certificate: (*models.X509Certificate)(parsed)})
		if err != nil {
			t.Fatalf("could not import certificate: %s", err)
		}
		if cert.Type != models.CertificateTypeImportedWithoutKey {
			t.Fatalf("expected ImportedWithoutKey, got %s", cert.Type)
		}
		if cert.Certificate.PublicKeyAlgorithm != x509.MLKEM {
			t.Fatalf("expected ML-KEM public key algorithm, got %v", cert.Certificate.PublicKeyAlgorithm)
		}
	})
}
