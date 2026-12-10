package keypolicy

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type rules = []models.AlgorithmRule

func TestRestricted(t *testing.T) {
	cases := []struct {
		name       string
		rules      rules
		alg        string
		size       int
		restricted bool
	}{
		{"rsa below min", rules{{Algorithm: "RSA", MinSize: 3072}}, "RSA", 2048, true},
		{"rsa at min", rules{{Algorithm: "RSA", MinSize: 3072}}, "RSA", 3072, false},
		{"other family", rules{{Algorithm: "RSA", MinSize: 3072}}, "ECDSA", 256, false},
		{"ecdsa in sizes", rules{{Algorithm: "ECDSA", Sizes: []int{224, 256}}}, "ECDSA", 256, true},
		{"ecdsa not in sizes", rules{{Algorithm: "ECDSA", Sizes: []int{224, 256}}}, "ECDSA", 384, false},
		{"family only", rules{{Algorithm: "AES"}}, "AES", 256, true},
		{"nil rules", nil, "RSA", 1024, false},
		{"unknown algorithm", DefaultRestricted(), "ML-DSA", 65, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, got := Restricted(tc.rules, tc.alg, tc.size)
			assert.Equal(t, tc.restricted, got)
			if got {
				assert.Equal(t, tc.alg, r.Algorithm)
			}
		})
	}
}

func TestAllowed(t *testing.T) {
	ecdsa384 := rules{{Algorithm: "ECDSA", MinSize: 384}}
	assert.True(t, Allowed(ecdsa384, "ECDSA", 384))
	assert.True(t, Allowed(ecdsa384, "ECDSA", 521))
	assert.False(t, Allowed(ecdsa384, "ECDSA", 256))
	assert.False(t, Allowed(ecdsa384, "RSA", 4096))

	rsaSizes := rules{{Algorithm: "RSA", Sizes: []int{3072, 4096}}}
	assert.True(t, Allowed(rsaSizes, "RSA", 4096))
	assert.False(t, Allowed(rsaSizes, "RSA", 8192))
	assert.True(t, Allowed(rules{{Algorithm: "RSA"}}, "RSA", 1024))
	assert.False(t, Allowed(rules{}, "RSA", 4096))
}

func TestValidate(t *testing.T) {
	bad := []rules{
		{{Algorithm: "RSA", MinSize: 3072, Sizes: []int{4096}}},
		{{Algorithm: "DSA"}},
		{{Algorithm: "RSA", Sizes: []int{0}}},
		{{Algorithm: "RSA", MinSize: -1}},
	}
	for _, r := range bad {
		err := Validate(r)
		assert.True(t, errors.Is(err, errs.ErrInvalidCryptoRule), "%v → %v", r, err)
	}
	assert.NoError(t, Validate(DefaultRestricted()))
	assert.NoError(t, Validate(nil))
}

func TestCheckMessages(t *testing.T) {
	err := CheckSystem(DefaultRestricted(), "RSA", 2048)
	require.Error(t, err)
	assert.True(t, errors.Is(err, errs.ErrCryptoPolicyViolation))
	assert.Equal(t, "crypto policy violation: RSA 2048 is restricted by the system crypto policy (RSA below 3072)", err.Error())
	assert.NoError(t, CheckSystem(DefaultRestricted(), "RSA", 3072))

	p := models.CryptoProfile{Name: "iot", AllowedAlgorithms: rules{{Algorithm: "ECDSA", MinSize: 384}}}
	err = CheckProfile(p, "ECDSA", 256)
	require.Error(t, err)
	assert.True(t, errors.Is(err, errs.ErrCryptoPolicyViolation))
	assert.Equal(t, "crypto policy violation: ECDSA 256 is not allowed by crypto profile iot", err.Error())
	assert.NoError(t, CheckProfile(p, "ECDSA", 384))
}

func TestDescribe(t *testing.T) {
	assert.Equal(t, "RSA", DescribeDeny(models.AlgorithmRule{Algorithm: "RSA"}))
	assert.Equal(t, "RSA below 3072", DescribeDeny(models.AlgorithmRule{Algorithm: "RSA", MinSize: 3072}))
	assert.Equal(t, "RSA 1024, 2048", DescribeDeny(models.AlgorithmRule{Algorithm: "RSA", Sizes: []int{1024, 2048}}))
	assert.Equal(t, "RSA 3072 and above", DescribeAllow(models.AlgorithmRule{Algorithm: "RSA", MinSize: 3072}))
	assert.Equal(t, "RSA 3072, 4096", DescribeAllow(models.AlgorithmRule{Algorithm: "RSA", Sizes: []int{3072, 4096}}))
}

func TestHashIsOrderIndependent(t *testing.T) {
	a := rules{{Algorithm: "RSA", MinSize: 3072}, {Algorithm: "ECDSA", MinSize: 384}}
	b := rules{{Algorithm: "ECDSA", MinSize: 384}, {Algorithm: "RSA", MinSize: 3072}}
	assert.Equal(t, Hash(a), Hash(b))
	assert.Equal(t, Hash(nil), Hash(rules{}))
	assert.NotEqual(t, Hash(DefaultRestricted()), Hash(DefaultRestricted()[:1]))
	assert.Len(t, Hash(a), 64)
}

func TestDefaultRestrictedIsACopy(t *testing.T) {
	d := DefaultRestricted()
	d[0].MinSize = 1
	assert.Equal(t, 3072, DefaultRestricted()[0].MinSize)
}

func TestBlocked(t *testing.T) {
	profile := rules{{Algorithm: "RSA"}, {Algorithm: "ECDSA", MinSize: 384}, {Algorithm: "AES", Sizes: []int{128}}}
	got := Blocked(DefaultRestricted(), profile)
	assert.Equal(t, rules{{Algorithm: "RSA"}, {Algorithm: "AES", Sizes: []int{128}}}, got)
	assert.Empty(t, Blocked(nil, profile))
}

func TestPublicKeySpec(t *testing.T) {
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	alg, size, ok := PublicKeySpec(&rk.PublicKey)
	assert.True(t, ok)
	assert.Equal(t, "RSA", alg)
	assert.Equal(t, 2048, size)

	ek, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	require.NoError(t, err)
	alg, size, ok = PublicKeySpec(&ek.PublicKey)
	assert.True(t, ok)
	assert.Equal(t, "ECDSA", alg)
	assert.Equal(t, 521, size)

	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	_, _, ok = PublicKeySpec(edPub)
	assert.False(t, ok)
}
