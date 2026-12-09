package config

import (
	"testing"

	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
)

// The compatibility modes are off unless the operator turns them on (C4 D3).
func TestCryptoPolicyConfig(t *testing.T) {
	empty, err := cconfig.DecodeStruct[KMSConfig](map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if empty.CryptoPolicy.AllowECB || empty.CryptoPolicy.AllowCBC {
		t.Fatalf("ECB and CBC must be off by default, got %+v", empty.CryptoPolicy)
	}
	on, err := cconfig.DecodeStruct[KMSConfig](map[string]any{"crypto_policy": map[string]any{"allow_ecb": true, "allow_cbc": true}})
	if err != nil {
		t.Fatal(err)
	}
	if !on.CryptoPolicy.AllowECB || !on.CryptoPolicy.AllowCBC {
		t.Fatalf("crypto_policy.allow_ecb and allow_cbc not decoded: %+v", on.CryptoPolicy)
	}
}
