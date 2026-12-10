package services

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/keypolicy"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	svcmock "github.com/lamassuiot/lamassuiot/v4/core/pkg/services/mock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func policyOf(rules []models.AlgorithmRule) *models.CryptoPolicy {
	return &models.CryptoPolicy{RestrictedAlgorithms: rules, Hash: keypolicy.Hash(rules), Baseline: keypolicy.BaselineV4}
}

func p256(t *testing.T) *ecdsa.PublicKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return &k.PublicKey
}

func p384(t *testing.T) *ecdsa.PublicKey {
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	return &k.PublicKey
}

func TestKeyPolicyGateFailsClosedBeforeFirstLoad(t *testing.T) {
	kms := new(svcmock.MockKMSService)
	kms.On("GetCryptoPolicy", mock.Anything).Return(nil, errors.New("connection refused"))
	gate := newKeyPolicyGate(kms, time.Minute, time.Now)

	err := gate.Check(context.Background(), p384(t), nil)
	assert.True(t, errors.Is(err, errs.ErrCryptoPolicyUnavailable), err)
	_, err = gate.Marks(context.Background(), "ECDSA", 384)
	assert.True(t, errors.Is(err, errs.ErrCryptoPolicyUnavailable), err)
}

func TestKeyPolicyGateServesCacheWhenKMSDown(t *testing.T) {
	clock := &fakeClock{now: time.Now()}
	kms := new(svcmock.MockKMSService)
	kms.On("GetCryptoPolicy", mock.Anything).Return(policyOf(keypolicy.DefaultRestricted()), nil).Once()
	kms.On("GetCryptoPolicy", mock.Anything).Return(nil, errors.New("down"))
	gate := newKeyPolicyGate(kms, time.Minute, clock.Now)

	require.NoError(t, gate.Check(context.Background(), p384(t), nil))
	clock.Advance(2 * time.Minute)
	err := gate.Check(context.Background(), p256(t), nil)
	assert.True(t, errors.Is(err, errs.ErrCryptoPolicyViolation), "the cached policy still applies: %v", err)
}

func TestKeyPolicyGateRefreshesAfterTTL(t *testing.T) {
	clock := &fakeClock{now: time.Now()}
	kms := new(svcmock.MockKMSService)
	kms.On("GetCryptoPolicy", mock.Anything).Return(policyOf(nil), nil).Once()
	kms.On("GetCryptoPolicy", mock.Anything).Return(policyOf(keypolicy.DefaultRestricted()), nil)
	gate := newKeyPolicyGate(kms, time.Minute, clock.Now)

	require.NoError(t, gate.Check(context.Background(), p256(t), nil))
	clock.Advance(30 * time.Second)
	require.NoError(t, gate.Check(context.Background(), p256(t), nil), "within the TTL the cached policy is used")
	clock.Advance(31 * time.Second)
	assert.True(t, errors.Is(gate.Check(context.Background(), p256(t), nil), errs.ErrCryptoPolicyViolation))
	kms.AssertNumberOfCalls(t, "GetCryptoPolicy", 2)
}

func TestKeyPolicyGateSystemBeforeProfile(t *testing.T) {
	kms := new(svcmock.MockKMSService)
	kms.On("GetCryptoPolicy", mock.Anything).Return(policyOf(keypolicy.DefaultRestricted()), nil)
	kms.On("GetCryptoProfile", mock.Anything, services.GetCryptoProfileInput{ID: "any-rsa"}).Return(&models.CryptoProfile{
		ID: "any-rsa", Name: "any-rsa", AllowedAlgorithms: []models.AlgorithmRule{{Algorithm: "RSA"}}}, nil)
	kms.On("GetCryptoProfile", mock.Anything, services.GetCryptoProfileInput{ID: "p521"}).Return(&models.CryptoProfile{
		ID: "p521", Name: "p521", AllowedAlgorithms: []models.AlgorithmRule{{Algorithm: "ECDSA", MinSize: 521}}}, nil)
	kms.On("GetCryptoProfile", mock.Anything, services.GetCryptoProfileInput{ID: "missing"}).Return(nil,
		errs.ErrCryptoProfileNotFound)
	gate := newKeyPolicyGate(kms, time.Minute, time.Now)
	ctx := context.Background()

	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	id := "any-rsa"
	err = gate.Check(ctx, &rk.PublicKey, &id)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "system crypto policy")

	id = "p521"
	err = gate.Check(ctx, p384(t), &id)
	require.Error(t, err)
	assert.Equal(t, "crypto policy violation: ECDSA 384 is not allowed by crypto profile p521", err.Error())

	id = "missing"
	err = gate.Check(ctx, p384(t), &id)
	assert.True(t, errors.Is(err, errs.ErrCryptoProfileNotFound), err)

	empty := ""
	assert.NoError(t, gate.Check(ctx, p384(t), &empty), "an empty profile id means no profile")
}

// CheckSpec is the pre-flight the CA runs before asking the KMS for a new key: same order and messages as Check.
func TestKeyPolicyGateCheckSpec(t *testing.T) {
	kms := new(svcmock.MockKMSService)
	kms.On("GetCryptoPolicy", mock.Anything).Return(policyOf(keypolicy.DefaultRestricted()), nil)
	kms.On("GetCryptoProfile", mock.Anything, services.GetCryptoProfileInput{ID: "p521"}).Return(&models.CryptoProfile{
		ID: "p521", Name: "p521", AllowedAlgorithms: []models.AlgorithmRule{{Algorithm: "ECDSA", MinSize: 521}}}, nil)
	kms.On("GetCryptoProfile", mock.Anything, services.GetCryptoProfileInput{ID: "missing"}).Return(nil,
		errs.ErrCryptoProfileNotFound)
	gate := newKeyPolicyGate(kms, time.Minute, time.Now)
	ctx := context.Background()

	err := gate.CheckSpec(ctx, "RSA", 2048, "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "system crypto policy")

	assert.NoError(t, gate.CheckSpec(ctx, "ECDSA", 384, ""), "no profile: only the system policy applies")

	err = gate.CheckSpec(ctx, "ECDSA", 384, "p521")
	require.Error(t, err)
	assert.Equal(t, "crypto policy violation: ECDSA 384 is not allowed by crypto profile p521", err.Error())

	assert.NoError(t, gate.CheckSpec(ctx, "ECDSA", 521, "p521"))

	err = gate.CheckSpec(ctx, "ECDSA", 521, "missing")
	assert.True(t, errors.Is(err, errs.ErrCryptoProfileNotFound), err)
}

func TestKeyPolicyGateMarks(t *testing.T) {
	kms := new(svcmock.MockKMSService)
	kms.On("GetCryptoPolicy", mock.Anything).Return(policyOf(nil), nil)
	gate := newKeyPolicyGate(kms, time.Minute, time.Now)
	m, err := gate.Marks(context.Background(), "ECDSA", 256)
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"compliant": true}, m[models.CryptoMarkSystemCompliantKey])
	assert.Contains(t, m, models.CryptoMarkDeprecatedKey)
}

func TestKeyPolicyGateCallsOnHashChange(t *testing.T) {
	clock := &fakeClock{now: time.Now()}
	kms := new(svcmock.MockKMSService)
	kms.On("GetCryptoPolicy", mock.Anything).Return(policyOf(nil), nil).Twice()
	kms.On("GetCryptoPolicy", mock.Anything).Return(policyOf(keypolicy.DefaultRestricted()), nil)
	gate := newKeyPolicyGate(kms, time.Minute, clock.Now)
	var got []models.CryptoPolicy
	gate.OnHashChange(func(p models.CryptoPolicy) { got = append(got, p) })
	ctx := context.Background()

	_, err := gate.Policy(ctx)
	require.NoError(t, err)
	assert.Empty(t, got, "the first load is not a change")
	clock.Advance(2 * time.Minute)
	_, err = gate.Policy(ctx)
	require.NoError(t, err)
	assert.Empty(t, got, "same hash: no change")
	clock.Advance(2 * time.Minute)
	_, err = gate.Policy(ctx)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, keypolicy.Hash(keypolicy.DefaultRestricted()), got[0].Hash)
}
