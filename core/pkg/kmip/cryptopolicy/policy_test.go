package cryptopolicy

import (
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func p[T any](v T) *T { return &v }

func mode(m kmip.BlockCipherMode) *kmip.CryptographicParameters {
	return &kmip.CryptographicParameters{BlockCipherMode: &m}
}

var gcm = Params{Mode: kmip.ModeGCM, Padding: kmip.PaddingNone, TagLen: 16}

func TestResolve(t *testing.T) {
	iv12, iv15, iv16 := make([]byte, 12), make([]byte, 15), make([]byte, 16)
	all := Policy{AllowECB: true, AllowCBC: true}
	cases := []struct {
		name     string
		policy   Policy
		req, def *kmip.CryptographicParameters
		alg      kmip.CryptographicAlgorithm
		op       kmip.Operation
		iv       []byte
		want     Params
		wantErr  error
	}{
		{name: "no mode is GCM", alg: kmip.AES, op: kmip.OpEncrypt, want: gcm},
		{name: "GCM decrypt takes the IV", alg: kmip.AES, op: kmip.OpDecrypt, iv: iv12, want: gcm},
		{name: "GCM decrypt needs a 12-byte IV", alg: kmip.AES, op: kmip.OpDecrypt, iv: iv16, wantErr: ErrBadParameters},
		{name: "GCM encrypt with a caller IV", alg: kmip.AES, op: kmip.OpEncrypt, iv: iv12, wantErr: ErrBadParameters},
		{name: "GCM with Random IV false", req: &kmip.CryptographicParameters{RandomIV: p(false)}, alg: kmip.AES, op: kmip.OpEncrypt, wantErr: ErrBadParameters},
		{name: "GCM with Random IV true", req: &kmip.CryptographicParameters{RandomIV: p(true)}, alg: kmip.AES, op: kmip.OpEncrypt, want: gcm},
		{name: "GCM with IV Length 128", req: &kmip.CryptographicParameters{IVLength: p(int32(128))}, alg: kmip.AES, op: kmip.OpEncrypt, wantErr: ErrBadParameters},
		{name: "GCM with IV Length 96", req: &kmip.CryptographicParameters{IVLength: p(int32(96))}, alg: kmip.AES, op: kmip.OpEncrypt, want: gcm},
		{name: "GCM with Tag Length 12", req: &kmip.CryptographicParameters{TagLength: p(int32(12))}, alg: kmip.AES, op: kmip.OpEncrypt, wantErr: ErrBadParameters},
		{name: "GCM with PKCS5", req: &kmip.CryptographicParameters{BlockCipherMode: p(kmip.ModeGCM), PaddingMethod: p(kmip.PaddingPKCS5)}, alg: kmip.AES, op: kmip.OpEncrypt, wantErr: ErrBadParameters},
		{name: "ECB off", req: mode(kmip.ModeECB), alg: kmip.AES, op: kmip.OpEncrypt, wantErr: ErrFeatureNotSupported},
		{name: "CBC off", req: mode(kmip.ModeCBC), alg: kmip.AES, op: kmip.OpEncrypt, wantErr: ErrFeatureNotSupported},
		{name: "ECB allowed pads None", policy: all, def: mode(kmip.ModeECB), req: mode(kmip.ModeECB), alg: kmip.AES, op: kmip.OpEncrypt, want: Params{Mode: kmip.ModeECB, Padding: kmip.PaddingNone}},
		{name: "ECB with PKCS5", policy: all, def: mode(kmip.ModeECB), req: &kmip.CryptographicParameters{BlockCipherMode: p(kmip.ModeECB), PaddingMethod: p(kmip.PaddingPKCS5)}, alg: kmip.AES, op: kmip.OpEncrypt, want: Params{Mode: kmip.ModeECB, Padding: kmip.PaddingPKCS5}},
		{name: "ECB with OAEP padding", policy: all, def: mode(kmip.ModeECB), req: &kmip.CryptographicParameters{BlockCipherMode: p(kmip.ModeECB), PaddingMethod: p(kmip.PaddingMethod(0x02))}, alg: kmip.AES, op: kmip.OpEncrypt, wantErr: ErrBadParameters},
		{name: "ECB with an IV", policy: all, def: mode(kmip.ModeECB), req: mode(kmip.ModeECB), alg: kmip.AES, op: kmip.OpEncrypt, iv: iv16, wantErr: ErrBadParameters},
		{name: "CBC IV of 15 bytes", policy: all, def: mode(kmip.ModeCBC), req: mode(kmip.ModeCBC), alg: kmip.AES, op: kmip.OpEncrypt, iv: iv15, wantErr: ErrBadParameters},
		{name: "CBC encrypt without IV: the backend generates it", policy: all, def: mode(kmip.ModeCBC), req: mode(kmip.ModeCBC), alg: kmip.AES, op: kmip.OpEncrypt, want: Params{Mode: kmip.ModeCBC, Padding: kmip.PaddingNone}},
		{name: "CBC encrypt with a caller IV", policy: all, def: mode(kmip.ModeCBC), req: mode(kmip.ModeCBC), alg: kmip.AES, op: kmip.OpEncrypt, iv: iv16, want: Params{Mode: kmip.ModeCBC, Padding: kmip.PaddingNone, IV: iv16}},
		{name: "CBC decrypt needs the IV", policy: all, def: mode(kmip.ModeCBC), req: mode(kmip.ModeCBC), alg: kmip.AES, op: kmip.OpDecrypt, wantErr: ErrBadParameters},
		{name: "CBC decrypt with the IV", policy: all, def: mode(kmip.ModeCBC), req: mode(kmip.ModeCBC), alg: kmip.AES, op: kmip.OpDecrypt, iv: iv16, want: Params{Mode: kmip.ModeCBC, Padding: kmip.PaddingNone}},
		{name: "an ECB key never does GCM", policy: all, req: mode(kmip.ModeGCM), def: mode(kmip.ModeECB), alg: kmip.AES, op: kmip.OpEncrypt, wantErr: ErrBadParameters},
		{name: "key default ECB, request nothing", policy: all, def: mode(kmip.ModeECB), alg: kmip.AES, op: kmip.OpEncrypt, want: Params{Mode: kmip.ModeECB, Padding: kmip.PaddingNone}},
		{name: "key default ECB once the switch is off", def: mode(kmip.ModeECB), alg: kmip.AES, op: kmip.OpEncrypt, wantErr: ErrFeatureNotSupported},
		{name: "key default ECB+PKCS5, request CBC: the default's padding does not carry over", policy: all, req: mode(kmip.ModeCBC),
			def: &kmip.CryptographicParameters{BlockCipherMode: p(kmip.ModeECB), PaddingMethod: p(kmip.PaddingPKCS5)}, alg: kmip.AES, op: kmip.OpEncrypt,
			iv: iv16, want: Params{Mode: kmip.ModeCBC, Padding: kmip.PaddingNone, IV: iv16}},
		{name: "a CBC key never does GCM", policy: all, req: mode(kmip.ModeGCM),
			def: &kmip.CryptographicParameters{BlockCipherMode: p(kmip.ModeCBC), IVLength: p(int32(128))}, alg: kmip.AES, op: kmip.OpEncrypt, wantErr: ErrBadParameters},
		// A GCM key (no default, or a GCM default) is never driven in ECB or CBC: an ECB/CBC encryption oracle would give
		// whoever may encrypt the GCM keystream of the key, so they could decrypt without the decrypt permission.
		{name: "a GCM key never does ECB", policy: all, req: mode(kmip.ModeECB), alg: kmip.AES, op: kmip.OpEncrypt, wantErr: ErrBadParameters},
		{name: "a GCM key never does CBC", policy: all, req: mode(kmip.ModeCBC), alg: kmip.AES, op: kmip.OpEncrypt, iv: iv16, wantErr: ErrBadParameters},
		{name: "a key with a GCM default never does ECB", policy: all, req: mode(kmip.ModeECB), def: mode(kmip.ModeGCM), alg: kmip.AES, op: kmip.OpEncrypt, wantErr: ErrBadParameters},
		{name: "an ECB key may do CBC", policy: all, req: mode(kmip.ModeCBC), def: mode(kmip.ModeECB), alg: kmip.AES, op: kmip.OpEncrypt, want: Params{Mode: kmip.ModeCBC, Padding: kmip.PaddingNone}},
		{name: "key default CBC+PKCS5, request CBC: same mode keeps the padding", policy: all, req: mode(kmip.ModeCBC),
			def: &kmip.CryptographicParameters{BlockCipherMode: p(kmip.ModeCBC), PaddingMethod: p(kmip.PaddingPKCS5)}, alg: kmip.AES, op: kmip.OpEncrypt,
			want: Params{Mode: kmip.ModeCBC, Padding: kmip.PaddingPKCS5}},
		{name: "request padding over key default mode", policy: all, req: &kmip.CryptographicParameters{PaddingMethod: p(kmip.PaddingPKCS5)}, def: mode(kmip.ModeCBC), alg: kmip.AES, op: kmip.OpEncrypt, want: Params{Mode: kmip.ModeCBC, Padding: kmip.PaddingPKCS5}},
		{name: "algorithm differs from the key", req: &kmip.CryptographicParameters{CryptographicAlgorithm: p(kmip.RSA)}, alg: kmip.AES, op: kmip.OpEncrypt, wantErr: ErrBadParameters},
		{name: "algorithm equal to the key", req: &kmip.CryptographicParameters{CryptographicAlgorithm: p(kmip.AES)}, alg: kmip.AES, op: kmip.OpEncrypt, want: gcm},
		{name: "a field the KMS does not read", req: &kmip.CryptographicParameters{Other: []string{"CounterLength"}}, alg: kmip.AES, op: kmip.OpEncrypt, wantErr: ErrBadParameters},
		{name: "a hashing algorithm on a cipher", req: &kmip.CryptographicParameters{HashingAlgorithm: p(kmip.HashSHA256)}, alg: kmip.AES, op: kmip.OpEncrypt, wantErr: ErrBadParameters},
		{name: "CTR", req: mode(kmip.BlockCipherMode(0x06)), alg: kmip.AES, op: kmip.OpEncrypt, wantErr: ErrFeatureNotSupported},
		{name: "not an AES key", alg: kmip.RSA, op: kmip.OpEncrypt, wantErr: ErrBadParameters},
		{name: "not a cipher operation", alg: kmip.AES, op: kmip.OpSign, wantErr: ErrBadParameters},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := c.policy.Resolve(c.req, c.def, c.alg, c.op, c.iv)
			if c.wantErr != nil {
				assert.ErrorIs(t, err, c.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}
}

func TestAllowed(t *testing.T) {
	assert.ErrorIs(t, Policy{}.Allowed(*mode(kmip.ModeECB)), ErrFeatureNotSupported)
	assert.ErrorIs(t, Policy{}.Allowed(*mode(kmip.ModeCBC)), ErrFeatureNotSupported)
	assert.NoError(t, Policy{AllowECB: true}.Allowed(*mode(kmip.ModeECB)))
	assert.NoError(t, Policy{}.Allowed(*mode(kmip.ModeGCM)))
	assert.NoError(t, Policy{}.Allowed(kmip.CryptographicParameters{}))
	assert.ErrorIs(t, Policy{}.Allowed(*mode(kmip.BlockCipherMode(0x06))), ErrFeatureNotSupported)
	assert.ErrorIs(t, Policy{}.Allowed(kmip.CryptographicParameters{Other: []string{"CounterLength"}}), ErrBadParameters)
	assert.ErrorIs(t, Policy{}.Allowed(kmip.CryptographicParameters{TagLength: p(int32(8))}), ErrBadParameters)
}
