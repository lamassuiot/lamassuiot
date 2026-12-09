package kmip_test

import (
	"encoding/json"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func enumMatches(t *testing.T, tag ttlv.Tag, name string, v uint32) {
	t.Helper()
	want, ok := ttlv.EnumByName(tag, name)
	if assert.True(t, ok, name) {
		assert.Equal(t, want, v, name)
	}
}

// Every C4 constant has the value the KMIP 2.1 tables give its name.
func TestCryptoEnumsMatchTables(t *testing.T) {
	for _, op := range []kmip.Operation{kmip.OpEncrypt, kmip.OpDecrypt} {
		enumMatches(t, ttlv.TagOperation, op.String(), uint32(op))
	}
	enumMatches(t, ttlv.TagCryptographicAlgorithm, kmip.EC.String(), uint32(kmip.EC))
	for _, m := range []kmip.BlockCipherMode{kmip.ModeCBC, kmip.ModeECB, kmip.ModeGCM} {
		enumMatches(t, ttlv.TagBlockCipherMode, m.String(), uint32(m))
	}
	for _, p := range []kmip.PaddingMethod{kmip.PaddingNone, kmip.PaddingPKCS5, kmip.PaddingPKCS1v15, kmip.PaddingPSS} {
		enumMatches(t, ttlv.TagPaddingMethod, p.String(), uint32(p))
	}
	for _, h := range []kmip.HashingAlgorithm{kmip.HashSHA1, kmip.HashSHA256, kmip.HashSHA384, kmip.HashSHA512} {
		enumMatches(t, ttlv.TagHashingAlgorithm, h.String(), uint32(h))
	}
	for _, s := range []kmip.DigitalSignatureAlgorithm{kmip.SigSHA1WithRSA, kmip.SigSHA256WithRSA, kmip.SigSHA384WithRSA,
		kmip.SigSHA512WithRSA, kmip.SigRSASSAPSS, kmip.SigECDSAWithSHA1, kmip.SigECDSAWithSHA256, kmip.SigECDSAWithSHA384,
		kmip.SigECDSAWithSHA512} {
		enumMatches(t, ttlv.TagDigitalSignatureAlgorithm, s.String(), uint32(s))
	}
}

func TestNewResultReasonsMatchTables(t *testing.T) {
	for _, r := range []kmip.ResultReason{kmip.ReasonBadCryptographicParameters, kmip.ReasonCryptographicFailure,
		kmip.ReasonFeatureNotSupported} {
		enumMatches(t, ttlv.TagResultReason, r.String(), uint32(r))
	}
}

func TestCryptoEnumsParse(t *testing.T) {
	m, err := kmip.ParseBlockCipherMode("GCM")
	require.NoError(t, err)
	assert.Equal(t, kmip.ModeGCM, m)
	p, err := kmip.ParsePaddingMethod("PKCS5")
	require.NoError(t, err)
	assert.Equal(t, kmip.PaddingPKCS5, p)
	_, err = kmip.ParseBlockCipherMode("CTR")
	assert.Error(t, err)
}

func TestCryptographicParametersJSON(t *testing.T) {
	var p kmip.CryptographicParameters
	require.NoError(t, json.Unmarshal([]byte(`{"BlockCipherMode":"ECB"}`), &p))
	require.NotNil(t, p.BlockCipherMode)
	assert.Equal(t, kmip.ModeECB, *p.BlockCipherMode)
	assert.Nil(t, p.PaddingMethod)

	out, err := json.Marshal(p)
	require.NoError(t, err)
	assert.JSONEq(t, `{"BlockCipherMode":"ECB"}`, string(out))

	full := kmip.CryptographicParameters{
		BlockCipherMode: ptr(kmip.ModeGCM), PaddingMethod: ptr(kmip.PaddingNone), HashingAlgorithm: ptr(kmip.HashSHA256),
		DigitalSignatureAlgorithm: ptr(kmip.SigRSASSAPSS), CryptographicAlgorithm: ptr(kmip.AES), RandomIV: ptr(true),
		IVLength: ptr(int32(96)), TagLength: ptr(int32(16)),
	}
	out, err = json.Marshal(full)
	require.NoError(t, err)
	var back kmip.CryptographicParameters
	require.NoError(t, json.Unmarshal(out, &back))
	assert.Equal(t, full, back)

	assert.Error(t, json.Unmarshal([]byte(`{"BlockCipherMode":"Nope"}`), &p))
	assert.Error(t, json.Unmarshal([]byte(`{"Foo":"ECB"}`), &p))
}

// The structure of CS-BC-M-1-21 step 0 (Create attribute) decodes into the struct.
func TestCryptographicParametersTTLV(t *testing.T) {
	tag := func(n string) ttlv.Tag {
		tg, ok := ttlv.TagByName(n)
		require.True(t, ok, n)
		return tg
	}
	node := &ttlv.Node{Tag: tag("CryptographicParameters"), Type: ttlv.TypeStructure, Children: []*ttlv.Node{
		{Tag: tag("BlockCipherMode"), Type: ttlv.TypeEnumeration, Value: uint32(0x02)},
	}}
	var p kmip.CryptographicParameters
	require.NoError(t, ttlv.Unmarshal(node, &p))
	require.NotNil(t, p.BlockCipherMode)
	assert.Equal(t, kmip.ModeECB, *p.BlockCipherMode)
	assert.Empty(t, p.Other)

	back, err := ttlv.Marshal(tag("CryptographicParameters"), p)
	require.NoError(t, err)
	assert.True(t, ttlv.Equal(node, back))
}

func ptr[T any](v T) *T { return &v }
