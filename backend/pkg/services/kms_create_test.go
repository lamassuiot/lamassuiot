package services

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/cryptoengines"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/cryptopolicy"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/lamassuiot/lamassuiot/v4/engines/crypto/softkeys"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mapStore is a softkeys.SecretStore in memory.
type mapStore struct {
	mu      sync.Mutex
	secrets map[string][]byte
}

func (s *mapStore) Put(_ context.Context, name string, b []byte) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.secrets[name]; ok {
		return "", fmt.Errorf("secret %s exists", name)
	}
	s.secrets[name] = append([]byte(nil), b...)
	return name, nil
}

func (s *mapStore) Get(_ context.Context, ref string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.secrets[ref]
	if !ok {
		return nil, fmt.Errorf("secret %s: %w", ref, softkeys.ErrNotFound)
	}
	return append([]byte(nil), b...), nil
}

func (s *mapStore) Delete(_ context.Context, ref string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.secrets[ref]; !ok {
		return fmt.Errorf("secret %s: %w", ref, softkeys.ErrNotFound)
	}
	delete(s.secrets, ref)
	return nil
}

// softEngine is a native engine over softkeys, as the secret-store engines are: signing keys and AES.
type softEngine struct {
	cryptoengines.CryptoEngine
	*softkeys.Backend
	info models.CryptoEngineInfo
}

func (e *softEngine) GetEngineConfig() models.CryptoEngineInfo { return e.info }

func newSoftEngine() *softEngine {
	logger := logrus.New()
	logger.SetOutput(io.Discard)
	info := models.CryptoEngineInfo{Provider: "soft", Type: models.Golang, SupportedKeyTypes: []models.SupportedKeyTypeInfo{
		{Type: models.KeyType(x509.ECDSA), Sizes: []int{256}},
	}}
	return &softEngine{Backend: softkeys.New(&mapStore{secrets: map[string][]byte{}}, softkeys.EngineCapabilities(info), logrus.NewEntry(logger)), info: info}
}

func newAESKMS(t *testing.T, policy cryptopolicy.Policy) (services.KMSService, *memKMSRepo) {
	t.Helper()
	repo := newMemKMSRepo()
	return newTestKMSWithPolicy(t, repo, policy, namedEngine{"soft-1", newSoftEngine()}), repo
}

func ptr[T any](v T) *T { return &v }

func TestCreateAESKey(t *testing.T) {
	svc, repo := newAESKMS(t, cryptopolicy.Policy{})
	key, err := svc.CreateKey(ctx, services.CreateKeyInput{Algorithm: "AES", Size: 256, Name: "k"})
	require.NoError(t, err)
	assert.Equal(t, "SymmetricKey", key.ObjectType)
	assert.Equal(t, "Active", key.State, "REST keys start Active")
	assert.Equal(t, 12, key.CryptographicUsageMask)
	assert.Empty(t, key.PublicKey)
	assert.Empty(t, key.PublicKeyID)
	assert.False(t, key.HasPrivateKey)
	assert.Equal(t, "AES", key.Algorithm)
	assert.Equal(t, 256, key.Size)

	_, o, err := repo.SelectObject(ctx, key.ID)
	require.NoError(t, err)
	assert.Equal(t, "SymmetricKey", o.ObjectType)
	assert.True(t, o.Sensitive)
	assert.False(t, o.Extractable)
}

func TestCreateWithoutActivationDateIsPreActive(t *testing.T) {
	svc, _ := newAESKMS(t, cryptopolicy.Policy{})
	for _, in := range []services.CreateKeyInput{
		{Algorithm: "AES", Size: 128, Name: "aes", PreActive: true},
		{Algorithm: "ECDSA", Size: 256, Name: "ec", PreActive: true},
	} {
		key, err := svc.CreateKey(ctx, in)
		require.NoError(t, err, in.Algorithm)
		assert.Equal(t, "PreActive", key.State, in.Algorithm)
	}
	past := time.Now().Add(-time.Hour)
	key, err := svc.CreateKey(ctx, services.CreateKeyInput{Algorithm: "AES", Size: 128, Name: "aes-past", PreActive: true, ActivationDate: &past})
	require.NoError(t, err)
	assert.Equal(t, "Active", key.State, "an activation date in the past activates the key")
}

func TestCreateAESRefusesBadLength(t *testing.T) {
	svc, repo := newAESKMS(t, cryptopolicy.Policy{})
	_, err := svc.CreateKey(ctx, services.CreateKeyInput{Algorithm: "AES", Size: 64, Name: "k"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "64")
	assert.Empty(t, repo.rows)
}

func TestCreateMaskOutsideType(t *testing.T) {
	svc, _ := newAESKMS(t, cryptopolicy.Policy{})
	sign := kmip.UsageSign
	_, err := svc.CreateKey(ctx, services.CreateKeyInput{Algorithm: "AES", Size: 128, Name: "k", UsageMask: &sign})
	assert.ErrorIs(t, err, errs.ErrValidateBadRequest)
	verify := kmip.UsageVerify
	_, err = svc.CreateKey(ctx, services.CreateKeyInput{Algorithm: "ECDSA", Size: 256, Name: "p", UsageMask: &verify})
	assert.ErrorIs(t, err, errs.ErrValidateBadRequest)
	_, err = svc.CreateKey(ctx, services.CreateKeyInput{Algorithm: "ECDSA", Size: 256, Name: "p", PublicUsageMask: &sign})
	assert.ErrorIs(t, err, errs.ErrValidateBadRequest)
	encrypt := kmip.UsageEncrypt
	key, err := svc.CreateKey(ctx, services.CreateKeyInput{Algorithm: "AES", Size: 128, Name: "enc", UsageMask: &encrypt})
	require.NoError(t, err)
	assert.Equal(t, int(kmip.UsageEncrypt), key.CryptographicUsageMask)
}

func TestCreateAESWithECBDefaultRefusedByPolicy(t *testing.T) {
	ecb := &kmip.CryptographicParameters{BlockCipherMode: ptr(kmip.ModeECB)}
	svc, repo := newAESKMS(t, cryptopolicy.Policy{})
	_, err := svc.CreateKey(ctx, services.CreateKeyInput{Algorithm: "AES", Size: 128, Name: "k", Parameters: ecb})
	assert.ErrorIs(t, err, errs.ErrFeatureNotSupported)
	assert.Empty(t, repo.rows, "nothing generated")

	svc, repo = newAESKMS(t, cryptopolicy.Policy{AllowECB: true})
	key, err := svc.CreateKey(ctx, services.CreateKeyInput{Algorithm: "AES", Size: 128, Name: "k", Parameters: ecb})
	require.NoError(t, err)
	_, o, _ := repo.SelectObject(ctx, key.ID)
	require.NotNil(t, o.CryptographicParameters)
	assert.Equal(t, kmip.ModeECB, *o.CryptographicParameters.BlockCipherMode)

	_, err = svc.CreateKey(ctx, services.CreateKeyInput{Algorithm: "ECDSA", Size: 256, Name: "p", Parameters: ecb})
	assert.ErrorIs(t, err, errs.ErrValidateBadRequest, "only symmetric keys keep Cryptographic Parameters")
}

func TestCreatePairPublicName(t *testing.T) {
	svc, repo := newAESKMS(t, cryptopolicy.Policy{})
	key, err := svc.CreateKey(ctx, services.CreateKeyInput{Algorithm: "ECDSA", Size: 256, Name: "priv", PublicName: "pub"})
	require.NoError(t, err)
	_, pub, _ := repo.SelectObject(ctx, key.PublicKeyID)
	assert.Equal(t, "pub", pub.Name)

	_, err = svc.CreateKey(ctx, services.CreateKeyInput{Algorithm: "ECDSA", Size: 256, Name: "other", PublicName: "priv"})
	assert.ErrorIs(t, err, errs.ErrKeyNameExists)
}

func TestCreateECIsStoredAsECDSA(t *testing.T) {
	svc, _ := newAESKMS(t, cryptopolicy.Policy{})
	key, err := svc.CreateKey(ctx, services.CreateKeyInput{Algorithm: "EC", Size: 256, Name: "ec"})
	require.NoError(t, err)
	assert.Equal(t, "ECDSA", key.Algorithm)
}

func TestGetCryptoEngineProviderListsAES(t *testing.T) {
	repo := newMemKMSRepo()
	svc := newTestKMSWithPolicy(t, repo, cryptopolicy.Policy{}, namedEngine{"soft-1", newSoftEngine()}, namedEngine{"spy-1", newSpyBackendEngine()})
	engines, err := svc.GetCryptoEngineProvider(ctx)
	require.NoError(t, err)
	byID := map[string]*models.CryptoEngineProvider{}
	for _, e := range engines {
		byID[e.ID] = e
	}
	assert.Contains(t, byID["soft-1"].SupportedKeyTypes, models.SupportedKeyTypeInfo{Type: models.KeyTypeAES, Sizes: []int{128, 192, 256}})
	for _, kt := range byID["spy-1"].SupportedKeyTypes {
		assert.NotEqual(t, models.KeyTypeAES, kt.Type)
	}
	assert.Len(t, newSoftEngine().GetEngineConfig().SupportedKeyTypes, 1, "the engine's own info is not changed")
}

// KMIP may create an object without Name (SKFF-M-1): the key has none.
func TestCreateKeyWithoutName(t *testing.T) {
	svc, repo := newAESKMS(t, cryptopolicy.Policy{})
	key, err := svc.CreateKey(ctx, services.CreateKeyInput{Algorithm: "AES", Size: 128, PreActive: true})
	require.NoError(t, err)
	assert.Empty(t, key.Name)
	_, o, _ := repo.SelectObject(ctx, key.ID)
	assert.Empty(t, o.Name)
	second, err := svc.CreateKey(ctx, services.CreateKeyInput{Algorithm: "AES", Size: 128, PreActive: true})
	require.NoError(t, err, "two keys without name do not collide")
	assert.NotEqual(t, key.ID, second.ID)
}

// A default no Encrypt could ever use is refused at creation, before any material is generated (final review, minor).
func TestCreateAESRefusesUnusableDefault(t *testing.T) {
	svc, repo := newAESKMS(t, cryptopolicy.Policy{AllowCBC: true})
	sha := kmip.HashSHA256
	oaep := kmip.PaddingMethod(0x02)
	cbc := kmip.ModeCBC
	rsa := kmip.RSA
	for name, p := range map[string]*kmip.CryptographicParameters{
		"a hashing algorithm":        {HashingAlgorithm: &sha},
		"an unknown padding":         {BlockCipherMode: &cbc, PaddingMethod: &oaep},
		"another algorithm than AES": {CryptographicAlgorithm: &rsa},
	} {
		_, err := svc.CreateKey(ctx, services.CreateKeyInput{Algorithm: "AES", Size: 128, Name: "k-" + name, Parameters: p})
		assert.ErrorIs(t, err, errs.ErrBadCryptographicParameters, name)
	}
	assert.Empty(t, repo.rows)
}
