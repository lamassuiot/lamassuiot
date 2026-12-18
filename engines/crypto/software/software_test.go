package software

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
)

func TestGetKeyRSAInPKCS1(t *testing.T) {
	engine := NewSoftwareCryptoEngine(logrus.StandardLogger().WithField("test", "TestGetKeyRSAInPKCS1"))

	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("could not generate RSA key: %s", err)
	}

	pkcs1Der := x509.MarshalPKCS1PrivateKey(key)
	pemString := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: pkcs1Der})

	_, err = engine.ParsePrivateKey(pemString)
	assert.NoError(t, err)
}

func TestGetKeyRSAInPKCS8(t *testing.T) {
	engine := NewSoftwareCryptoEngine(logrus.StandardLogger().WithField("test", "TestGetKeyRSAInPKCS8"))

	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("could not generate RSA key: %s", err)
	}

	pkcs8Der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("could not marshal RSA key: %s", err)
	}

	pemString := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8Der})

	_, err = engine.ParsePrivateKey(pemString)
	assert.NoError(t, err)
}

func TestGetKeyECDSAInPKCS8(t *testing.T) {
	engine := NewSoftwareCryptoEngine(logrus.StandardLogger().WithField("test", "TestGetKeyECDSAInPKCS8"))

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("could not generate ECDSA key: %s", err)
	}

	pkcs8Der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("could not marshal ECDSA key: %s", err)
	}

	pemString := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8Der})

	_, err = engine.ParsePrivateKey(pemString)
	assert.NoError(t, err)
}

func TestGetKeyECDSAInSec1(t *testing.T) {
	engine := NewSoftwareCryptoEngine(logrus.StandardLogger().WithField("test", "TestGetKeyECDSAInSec1"))

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("could not generate ECDSA key: %s", err)
	}

	pkcs8Der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("could not marshal ECDSA key: %s", err)
	}

	pemString := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: pkcs8Der})

	_, err = engine.ParsePrivateKey(pemString)
	assert.NoError(t, err)
}

func TestParseDecapsulationKey(t *testing.T) {
	engine := NewSoftwareCryptoEngine(logrus.StandardLogger().WithField("test", "TestParseDecapsulationKey"))

	dk, err := mlkem.GenerateKey768()
	assert.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(dk)
	assert.NoError(t, err)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

	parsed, err := engine.ParseDecapsulationKey(pemBytes)
	assert.NoError(t, err)
	assert.Equal(t, dk.Bytes(), parsed.(*mlkem.DecapsulationKey768).Bytes())

	_, err = engine.ParsePrivateKey(pemBytes)
	assert.Error(t, err)

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	assert.NoError(t, err)
	der, err = x509.MarshalPKCS8PrivateKey(ecKey)
	assert.NoError(t, err)
	_, err = engine.ParseDecapsulationKey(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	assert.Error(t, err)
}

func TestMLKEMDecapsulationKeyLifecycle(t *testing.T) {
	engine := NewSoftwareCryptoEngine(logrus.StandardLogger().WithField("test", "TestMLKEMDecapsulationKeyLifecycle"))

	for _, parameterSet := range []int{768, 1024} {
		keyID, key, err := engine.CreateMLKEMDecapsulationKey(context.Background(), parameterSet)
		assert.NoError(t, err)

		importedID, _, err := engine.ImportMLKEMDecapsulationKey(key)
		assert.NoError(t, err)
		assert.Equal(t, keyID, importedID)
	}

	_, _, err := engine.CreateMLKEMDecapsulationKey(context.Background(), 512)
	assert.Error(t, err)
}
