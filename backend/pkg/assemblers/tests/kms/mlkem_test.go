package kms

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
)

func TestMLKEMKeys(t *testing.T) {
	kmsTest, err := StartKMSServiceTestServer(t)
	if err != nil {
		t.Fatalf("could not create KMS test server: %s", err)
	}
	ctx := context.Background()
	sdk := kmsTest.HttpKMSSDK

	for _, size := range []int{768, 1024} {
		key, err := sdk.CreateKey(ctx, services.CreateKeyInput{
			Algorithm: "ML-KEM",
			Size:      size,
			EngineID:  "filesystem-1",
			Name:      "ML-KEM key",
		})
		if err != nil {
			t.Fatalf("could not create ML-KEM-%d key: %s", size, err)
		}
		if key.Algorithm != "ML-KEM" || key.Size != size || !key.HasPrivateKey {
			t.Fatalf("unexpected key: %+v", key)
		}

		encapsulation, err := sdk.EncapsulateKey(ctx, services.EncapsulateKeyInput{Identifier: key.PKCS11URI})
		if err != nil {
			t.Fatalf("could not encapsulate: %s", err)
		}

		decapsulation, err := sdk.DecapsulateKey(ctx, services.DecapsulateKeyInput{
			Identifier: key.PKCS11URI,
			Ciphertext: encapsulation.Ciphertext,
		})
		if err != nil {
			t.Fatalf("could not decapsulate: %s", err)
		}
		if !bytes.Equal(decapsulation.SharedKey, encapsulation.SharedKey) {
			t.Fatal("decapsulated shared key differs from the encapsulated one")
		}

		_, err = sdk.SignMessage(ctx, services.SignMessageInput{
			Identifier:  key.PKCS11URI,
			Algorithm:   "Ed25519_PURE",
			Message:     []byte("message"),
			MessageType: models.Raw,
		})
		if err == nil {
			t.Fatal("signing with a KEM key should fail")
		}

		if err = sdk.DeleteKeyByID(ctx, services.GetKeyInput{Identifier: key.PKCS11URI}); err != nil {
			t.Fatalf("could not delete ML-KEM key: %s", err)
		}
	}
}

func TestMLKEMImportKey(t *testing.T) {
	kmsTest, err := StartKMSServiceTestServer(t)
	if err != nil {
		t.Fatalf("could not create KMS test server: %s", err)
	}

	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}

	key, err := kmsTest.HttpKMSSDK.ImportKey(context.Background(), services.ImportKeyInput{
		Name:       "imported ML-KEM key",
		PrivateKey: dk,
		EngineID:   "filesystem-1",
	})
	if err != nil {
		t.Fatalf("could not import ML-KEM key: %s", err)
	}
	if key.Algorithm != "ML-KEM" || key.Size != 768 {
		t.Fatalf("unexpected key: %+v", key)
	}

	sharedKey, ciphertext := dk.EncapsulationKey().Encapsulate()
	decapsulation, err := kmsTest.HttpKMSSDK.DecapsulateKey(context.Background(), services.DecapsulateKeyInput{
		Identifier: key.PKCS11URI,
		Ciphertext: ciphertext,
	})
	if err != nil {
		t.Fatalf("could not decapsulate: %s", err)
	}
	if !bytes.Equal(decapsulation.SharedKey, sharedKey) {
		t.Fatal("decapsulated shared key differs from the encapsulated one")
	}
}

func TestEncapsulateRejectsNonKEMKey(t *testing.T) {
	kmsTest, err := StartKMSServiceTestServer(t)
	if err != nil {
		t.Fatalf("could not create KMS test server: %s", err)
	}

	key, err := kmsTest.HttpKMSSDK.CreateKey(context.Background(), services.CreateKeyInput{
		Algorithm: "RSA",
		Size:      2048,
		EngineID:  "filesystem-1",
		Name:      "RSA key",
	})
	if err != nil {
		t.Fatalf("could not create RSA key: %s", err)
	}

	if _, err = kmsTest.HttpKMSSDK.EncapsulateKey(context.Background(), services.EncapsulateKeyInput{Identifier: key.PKCS11URI}); err == nil {
		t.Fatal("encapsulating with an RSA key should fail")
	}
}
