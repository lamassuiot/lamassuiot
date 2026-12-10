package services

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/cryptoengines"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/keypolicy"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/cryptopolicy"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// wideSpy is a spy engine that accepts the strong sizes too, so the system policy, not the engine, decides.
type wideSpy struct{ *spyBackendEngine }

func newWideSpy() wideSpy { return wideSpy{newSpyBackendEngine()} }

func (w wideSpy) Capabilities() cryptoengines.Capabilities {
	caps := cryptoengines.Capabilities{}
	for _, op := range []kmip.Operation{kmip.OpCreateKeyPair, kmip.OpRegister, kmip.OpSign, kmip.OpDestroy} {
		caps.Items = append(caps.Items,
			cryptoengines.Capability{Operation: op, Algorithm: kmip.RSA, Lengths: []int{2048, 3072, 4096}},
			cryptoengines.Capability{Operation: op, Algorithm: kmip.ECDSA, Lengths: []int{256, 384, 521}})
	}
	return caps
}

// newTestKMSRestricted builds a KMS over repo whose system crypto policy is restricted (nil: no restriction).
func newTestKMSRestricted(t *testing.T, repo *memKMSRepo, restricted []models.AlgorithmRule, engines ...namedEngine) services.KMSService {
	t.Helper()
	logger := logrus.New()
	logger.SetOutput(io.Discard)
	byID := map[string]*Engine{}
	for i, e := range engines {
		byID[e.id] = &Engine{Default: i == 0, Service: e.engine}
	}
	svc, err := NewKMSService(KMSServiceBuilder{Logger: logrus.NewEntry(logger), CryptoEngines: byID, KMSStorage: repo,
		Policy: cryptopolicy.Policy{AllowCBC: true}, RestrictedAlgorithms: restricted})
	require.NoError(t, err)
	return svc
}

func TestCreateKeyRefusesRestrictedSpec(t *testing.T) {
	ctx := context.Background()
	repo := newMemKMSRepo()
	engine := newWideSpy()
	svc := newTestKMSRestricted(t, repo, keypolicy.DefaultRestricted(), namedEngine{"e1", engine})

	_, err := svc.CreateKey(ctx, services.CreateKeyInput{Algorithm: "RSA", Size: 2048, Name: "weak"})
	require.Error(t, err)
	assert.True(t, errors.Is(err, errs.ErrCryptoPolicyViolation), err)
	assert.Equal(t, "crypto policy violation: RSA 2048 is restricted by the system crypto policy (RSA below 3072)", err.Error())
	assert.Empty(t, engine.calls, "refused before the engine is called")
	assert.Empty(t, repo.rows)

	key, err := svc.CreateKey(ctx, services.CreateKeyInput{Algorithm: "RSA", Size: 3072, Name: "fit"})
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"compliant": true}, key.Metadata[models.CryptoMarkSystemCompliantKey])
	assert.NotContains(t, key.Metadata, models.CryptoMarkDeprecatedKey)

	_, err = svc.CreateKey(ctx, services.CreateKeyInput{Algorithm: "EC", Size: 256, Name: "kmip-ec"})
	assert.True(t, errors.Is(err, errs.ErrCryptoPolicyViolation), "KMIP's EC is checked as ECDSA: %v", err)
}

func TestCreateKeyMarksAWeakKeyTheSystemAllows(t *testing.T) {
	svc := newTestKMSRestricted(t, newMemKMSRepo(), nil, namedEngine{"e1", newWideSpy()})
	key, err := svc.CreateKey(context.Background(), services.CreateKeyInput{Algorithm: "RSA", Size: 2048, Name: "weak",
		Metadata: map[string]any{"owner": "ops"}})
	require.NoError(t, err)
	dep, ok := key.Metadata[models.CryptoMarkDeprecatedKey].(map[string]any)
	require.True(t, ok, "deprecated mark: %v", key.Metadata)
	assert.Equal(t, "RSA below 3072", dep["violates"])
	assert.Equal(t, map[string]any{"compliant": true}, key.Metadata[models.CryptoMarkSystemCompliantKey])
	assert.Equal(t, "ops", key.Metadata["owner"])
}

func TestImportKeyRefusesRestrictedSpec(t *testing.T) {
	repo := newMemKMSRepo()
	engine := newWideSpy()
	svc := newTestKMSRestricted(t, repo, keypolicy.DefaultRestricted(), namedEngine{"e1", engine})
	weak, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	_, err = svc.ImportKey(context.Background(), services.ImportKeyInput{PrivateKey: weak, EngineID: "e1", Name: "weak"})
	assert.True(t, errors.Is(err, errs.ErrCryptoPolicyViolation), err)
	assert.Empty(t, engine.calls, "refused before the engine is called")

	fit, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	key, err := svc.ImportKey(context.Background(), services.ImportKeyInput{PrivateKey: fit, EngineID: "e1", Name: "fit"})
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"compliant": true}, key.Metadata[models.CryptoMarkSystemCompliantKey])
}

func TestGetCryptoPolicy(t *testing.T) {
	rules := []models.AlgorithmRule{{Algorithm: "RSA", MinSize: 2048}}
	svc := newTestKMSRestricted(t, newMemKMSRepo(), rules, namedEngine{"e1", newWideSpy()})
	p, err := svc.GetCryptoPolicy(context.Background())
	require.NoError(t, err)
	assert.Equal(t, rules, p.RestrictedAlgorithms)
	assert.Equal(t, "v4", p.Baseline)
	assert.Equal(t, keypolicy.Hash(rules), p.Hash)
	assert.False(t, p.AESModes.AllowECB)
	assert.True(t, p.AESModes.AllowCBC)

	none := newTestKMSRestricted(t, newMemKMSRepo(), nil, namedEngine{"e1", newWideSpy()})
	p, err = none.GetCryptoPolicy(context.Background())
	require.NoError(t, err)
	assert.NotNil(t, p.RestrictedAlgorithms, "an empty policy is served as [], not null")
	assert.Empty(t, p.RestrictedAlgorithms)
}

func newTestKMSPolicyAndProfiles(t *testing.T, restricted []models.AlgorithmRule) (services.KMSService, *wideSpy) {
	t.Helper()
	logger := logrus.New()
	logger.SetOutput(io.Discard)
	engine := newWideSpy()
	svc, err := NewKMSService(KMSServiceBuilder{Logger: logrus.NewEntry(logger), KMSStorage: newMemKMSRepo(),
		CryptoEngines:        map[string]*Engine{"e1": {Default: true, Service: engine}},
		RestrictedAlgorithms: restricted, CryptoProfileStorage: newMemCryptoProfileRepo()})
	require.NoError(t, err)
	return svc, &engine
}

func TestCryptoProfileOnCreateKey(t *testing.T) {
	ctx := context.Background()
	svc, engine := newTestKMSPolicyAndProfiles(t, nil)
	p, err := svc.CreateCryptoProfile(ctx, services.CreateCryptoProfileInput{Name: "p384",
		AllowedAlgorithms: []models.AlgorithmRule{{Algorithm: "ECDSA", MinSize: 384}}})
	require.NoError(t, err)

	_, err = svc.CreateKey(ctx, services.CreateKeyInput{Algorithm: "ECDSA", Size: 256, Name: "weak", CryptoProfileID: p.ID})
	require.Error(t, err)
	assert.True(t, errors.Is(err, errs.ErrCryptoPolicyViolation), err)
	assert.Equal(t, "crypto policy violation: ECDSA 256 is not allowed by crypto profile p384", err.Error())
	assert.Empty(t, engine.calls, "refused before the engine is called")

	_, err = svc.CreateKey(ctx, services.CreateKeyInput{Algorithm: "ECDSA", Size: 384, Name: "fit", CryptoProfileID: p.ID})
	require.NoError(t, err)

	_, err = svc.CreateKey(ctx, services.CreateKeyInput{Algorithm: "ECDSA", Size: 384, Name: "x", CryptoProfileID: "missing"})
	assert.True(t, errors.Is(err, errs.ErrValidateBadRequest), err)
	assert.True(t, errors.Is(err, errs.ErrCryptoProfileNotFound), err)

	weak, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, err = svc.ImportKey(ctx, services.ImportKeyInput{PrivateKey: weak, Name: "imp", CryptoProfileID: p.ID})
	assert.True(t, errors.Is(err, errs.ErrCryptoPolicyViolation), err)
}

func TestCryptoProfileOnCreateKeySystemFirst(t *testing.T) {
	ctx := context.Background()
	svc, _ := newTestKMSPolicyAndProfiles(t, keypolicy.DefaultRestricted())
	p, err := svc.CreateCryptoProfile(ctx, services.CreateCryptoProfileInput{Name: "any-rsa",
		AllowedAlgorithms: []models.AlgorithmRule{{Algorithm: "RSA"}}})
	require.NoError(t, err)
	_, err = svc.CreateKey(ctx, services.CreateKeyInput{Algorithm: "RSA", Size: 2048, Name: "weak", CryptoProfileID: p.ID})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "system crypto policy")
}
