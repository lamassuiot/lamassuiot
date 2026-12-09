package cryptopolicy

import (
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSignatureAlgorithm(t *testing.T) {
	cases := []struct {
		name    string
		params  *kmip.CryptographicParameters
		alg     kmip.CryptographicAlgorithm
		want    string
		wantErr bool
	}{
		{name: "RSA default", alg: kmip.RSA, want: "RSASSA_PKCS1_V1_5_SHA_256"},
		{name: "ECDSA default", alg: kmip.ECDSA, want: "ECDSA_SHA_256"},
		{name: "RSA SHA-384 PSS", params: &kmip.CryptographicParameters{HashingAlgorithm: p(kmip.HashSHA384), PaddingMethod: p(kmip.PaddingPSS)}, alg: kmip.RSA, want: "RSASSA_PSS_SHA_384"},
		{name: "RSA SHA-512 PKCS1", params: &kmip.CryptographicParameters{HashingAlgorithm: p(kmip.HashSHA512), PaddingMethod: p(kmip.PaddingPKCS1v15)}, alg: kmip.RSA, want: "RSASSA_PKCS1_V1_5_SHA_512"},
		{name: "RSA by signature algorithm", params: &kmip.CryptographicParameters{DigitalSignatureAlgorithm: p(kmip.SigSHA256WithRSA)}, alg: kmip.RSA, want: "RSASSA_PKCS1_V1_5_SHA_256"},
		{name: "RSASSA-PSS takes the hash", params: &kmip.CryptographicParameters{DigitalSignatureAlgorithm: p(kmip.SigRSASSAPSS), HashingAlgorithm: p(kmip.HashSHA512)}, alg: kmip.RSA, want: "RSASSA_PSS_SHA_512"},
		{name: "ECDSA by signature algorithm", params: &kmip.CryptographicParameters{DigitalSignatureAlgorithm: p(kmip.SigECDSAWithSHA512)}, alg: kmip.ECDSA, want: "ECDSA_SHA_512"},
		{name: "ECDSA by hash", params: &kmip.CryptographicParameters{HashingAlgorithm: p(kmip.HashSHA384)}, alg: kmip.ECDSA, want: "ECDSA_SHA_384"},
		{name: "SHA-1 hash refused", params: &kmip.CryptographicParameters{HashingAlgorithm: p(kmip.HashSHA1)}, alg: kmip.RSA, wantErr: true},
		{name: "SHA-1 RSA refused", params: &kmip.CryptographicParameters{DigitalSignatureAlgorithm: p(kmip.SigSHA1WithRSA)}, alg: kmip.RSA, wantErr: true},
		{name: "SHA-1 ECDSA refused", params: &kmip.CryptographicParameters{DigitalSignatureAlgorithm: p(kmip.SigECDSAWithSHA1)}, alg: kmip.ECDSA, wantErr: true},
		{name: "RSA signature on ECDSA key", params: &kmip.CryptographicParameters{DigitalSignatureAlgorithm: p(kmip.SigSHA256WithRSA)}, alg: kmip.ECDSA, wantErr: true},
		{name: "padding on ECDSA", params: &kmip.CryptographicParameters{PaddingMethod: p(kmip.PaddingPSS)}, alg: kmip.ECDSA, wantErr: true},
		{name: "block cipher mode on a signature", params: mode(kmip.ModeGCM), alg: kmip.RSA, wantErr: true},
		{name: "AES key", alg: kmip.AES, wantErr: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := SignatureAlgorithm(c.params, c.alg)
			if c.wantErr {
				assert.ErrorIs(t, err, ErrBadParameters)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}
}
