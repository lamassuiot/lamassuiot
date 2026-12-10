package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/keypolicy"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
)

// The compatibility modes are off unless the operator turns them on (C4 D3).
func TestCryptoPolicyConfig(t *testing.T) {
	empty, err := cconfig.DecodeStruct[KMSConfig](map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if empty.CryptoPolicy.AESModes.AllowECB || empty.CryptoPolicy.AESModes.AllowCBC {
		t.Fatalf("ECB and CBC must be off by default, got %+v", empty.CryptoPolicy)
	}
	on, err := cconfig.DecodeStruct[KMSConfig](map[string]any{"crypto_policy": map[string]any{"aes_modes": map[string]any{"allow_ecb": true, "allow_cbc": true}}})
	if err != nil {
		t.Fatal(err)
	}
	if !on.CryptoPolicy.AESModes.AllowECB || !on.CryptoPolicy.AESModes.AllowCBC {
		t.Fatalf("crypto_policy.aes_modes.allow_ecb and allow_cbc not decoded: %+v", on.CryptoPolicy)
	}
}

// A missing restricted_algorithms means the factory default; an explicit empty list means no restriction.
func TestRestrictedAlgorithmsConfig(t *testing.T) {
	decode := func(t *testing.T, raw map[string]any) KMSConfig {
		t.Helper()
		c, err := cconfig.DecodeStruct[KMSConfig](raw)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if got := decode(t, map[string]any{}).CryptoPolicy.EffectiveRestrictedAlgorithms(); !reflect.DeepEqual(got, keypolicy.DefaultRestricted()) {
		t.Fatalf("absent: want the default, got %+v", got)
	}
	nullCfg := decode(t, map[string]any{"crypto_policy": map[string]any{"restricted_algorithms": nil}})
	if got := nullCfg.CryptoPolicy.EffectiveRestrictedAlgorithms(); !reflect.DeepEqual(got, keypolicy.DefaultRestricted()) {
		t.Fatalf("null: want the default, got %+v", got)
	}
	emptyCfg := decode(t, map[string]any{"crypto_policy": map[string]any{"restricted_algorithms": []any{}}})
	if got := emptyCfg.CryptoPolicy.EffectiveRestrictedAlgorithms(); len(got) != 0 {
		t.Fatalf("empty: want no restriction, got %+v", got)
	}
	one := decode(t, map[string]any{"crypto_policy": map[string]any{"restricted_algorithms": []any{
		map[string]any{"algorithm": "RSA", "min_size": 2048},
	}}})
	if got := one.CryptoPolicy.EffectiveRestrictedAlgorithms(); !reflect.DeepEqual(got, []models.AlgorithmRule{{Algorithm: "RSA", MinSize: 2048}}) {
		t.Fatalf("one rule: got %+v", got)
	}
	rc := decode(t, map[string]any{"crypto_policy": map[string]any{"recompute": map[string]any{}}}).CryptoPolicy.Recompute.WithDefaults()
	if rc.BatchSize != 500 || rc.Pause != 250*time.Millisecond {
		t.Fatalf("recompute defaults: got %+v", rc)
	}
}

// The real loader (viper) must keep an explicit empty list distinct from an absent one.
func TestRestrictedAlgorithmsLoadedFromFile(t *testing.T) {
	load := func(t *testing.T, yml string) *KMSConfig {
		t.Helper()
		path := filepath.Join(t.TempDir(), "config.yml")
		if err := os.WriteFile(path, []byte(yml), 0600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("LAMASSU_CONFIG_FILE", path)
		conf, err := cconfig.LoadConfig[KMSConfig](nil)
		if err != nil {
			t.Fatal(err)
		}
		return conf
	}
	if got := load(t, "crypto_policy:\n  restricted_algorithms: []\n").CryptoPolicy.EffectiveRestrictedAlgorithms(); len(got) != 0 {
		t.Fatalf("empty list: want no restriction, got %+v", got)
	}
	if got := load(t, "crypto_policy:\n  aes_modes:\n    allow_ecb: true\n").CryptoPolicy.EffectiveRestrictedAlgorithms(); !reflect.DeepEqual(got, keypolicy.DefaultRestricted()) {
		t.Fatalf("absent: want the default, got %+v", got)
	}
	c := load(t, "crypto_policy:\n  restricted_algorithms:\n    - algorithm: ECDSA\n      sizes: [224, 256]\n  recompute:\n    pause: 1s\n")
	if got := c.CryptoPolicy.EffectiveRestrictedAlgorithms(); !reflect.DeepEqual(got, []models.AlgorithmRule{{Algorithm: "ECDSA", Sizes: []int{224, 256}}}) {
		t.Fatalf("sizes: got %+v", got)
	}
	if c.CryptoPolicy.Recompute.Pause != time.Second {
		t.Fatalf("pause: got %s", c.CryptoPolicy.Recompute.Pause)
	}
}
