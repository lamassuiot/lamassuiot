package kms

import (
	"context"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// AES over REST, end to end through the SDK (C4 §8).
func TestRESTEncryptDecrypt(t *testing.T) {
	kmsTest, err := StartKMSServiceTestServer(t)
	require.NoError(t, err)
	ctx := context.Background()
	sdk := kmsTest.HttpKMSSDK

	key, err := sdk.CreateKey(ctx, services.CreateKeyInput{Algorithm: "AES", Size: 256, Name: "aes-e2e"})
	require.NoError(t, err)
	byKey := services.KeyActionInput{Identifier: key.ID}

	out, err := sdk.EncryptMessage(ctx, services.EncryptInput{KeyActionInput: byKey, Plaintext: []byte("hello"), AAD: []byte("ctx")})
	require.NoError(t, err)
	assert.Equal(t, kmip.ModeGCM, out.Mode)
	assert.Len(t, out.IV, 12)
	assert.Len(t, out.Tag, 16)

	plain, err := sdk.DecryptMessage(ctx, services.DecryptInput{KeyActionInput: byKey, Ciphertext: out.Ciphertext, IV: out.IV, Tag: out.Tag, AAD: []byte("ctx")})
	require.NoError(t, err)
	assert.Equal(t, []byte("hello"), plain.Plaintext)

	t.Run("tampered", func(t *testing.T) {
		tag := append([]byte(nil), out.Tag...)
		tag[0] ^= 1
		_, err := sdk.DecryptMessage(ctx, services.DecryptInput{KeyActionInput: byKey, Ciphertext: out.Ciphertext, IV: out.IV, Tag: tag, AAD: []byte("ctx")})
		assert.ErrorIs(t, err, errs.ErrCryptographicFailure)
	})
	t.Run("ECB is off by default", func(t *testing.T) {
		ecb := kmip.ModeECB
		_, err := sdk.EncryptMessage(ctx, services.EncryptInput{KeyActionInput: byKey, Plaintext: make([]byte, 16),
			Parameters: &kmip.CryptographicParameters{BlockCipherMode: &ecb}})
		assert.ErrorIs(t, err, errs.ErrFeatureNotSupported)
	})
	t.Run("an RSA key does not encrypt", func(t *testing.T) {
		rsaKey, err := sdk.CreateKey(ctx, services.CreateKeyInput{Algorithm: "RSA", Size: 2048, Name: "rsa-e2e"})
		require.NoError(t, err)
		_, err = sdk.EncryptMessage(ctx, services.EncryptInput{KeyActionInput: services.KeyActionInput{Identifier: rsaKey.ID}, Plaintext: []byte("x")})
		assert.ErrorIs(t, err, errs.ErrKeyUsageNotAllowed)
	})
	t.Run("the key is listed without public fields", func(t *testing.T) {
		got, err := sdk.GetKey(ctx, services.GetKeyInput{Identifier: key.ID})
		require.NoError(t, err)
		assert.Equal(t, "SymmetricKey", got.ObjectType)
		assert.Empty(t, got.PublicKeyID)
	})
}
