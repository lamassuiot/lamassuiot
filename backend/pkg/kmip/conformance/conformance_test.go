package conformance

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/assemblers/tests"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/kmip/dispatch"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/kmip/ops"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/engines/storage/postgres"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// c4Capabilities is what the in-process target declares: the object types, algorithms and modes of its filesystem
// engine with ECB and CBC turned on (C4 D4: production keeps them off), and the operations registered by ops.Register.
func c4Capabilities() Capabilities {
	d := dispatch.New()
	ops.Register(d, nil)
	return NewInProcess(d, Capabilities{
		ObjectTypes:      []kmip.ObjectType{kmip.SymmetricKey, kmip.PrivateKey, kmip.PublicKey},
		Algorithms:       []kmip.CryptographicAlgorithm{kmip.AES, kmip.RSA, kmip.ECDSA, kmip.EC},
		BlockCipherModes: []uint32{uint32(kmip.ModeCBC), uint32(kmip.ModeECB), uint32(kmip.ModeGCM)},
		PaddingMethods:   []uint32{uint32(kmip.PaddingNone), uint32(kmip.PaddingPKCS5)},
	}).Capabilities()
}

// inProcessTarget is the dispatcher over the KMS core, every item allowed (test-only): Postgres and the filesystem
// engine in Docker, the C3 and C4 handlers registered, ECB and CBC turned on.
func inProcessTarget(t *testing.T) Target {
	server, err := tests.TestServiceBuilder{}.WithDatabase(postgres.KMS_SCHEMA, postgres.CA_SCHEMA).
		WithKMSCryptoPolicy(config.CryptoPolicy{AESModes: models.AESModes{AllowECB: true, AllowCBC: true}}).Build(t)
	require.NoError(t, err)
	d := dispatch.New(dispatch.WithAuthorizer(dispatch.AllowAll))
	ops.Register(d, server.KMS.Service)
	return NewInProcess(d, c4Capabilities())
}

// TestOASISConformance replays every OASIS 2.1 vector against the in-process target. The manifest is strict: a pass
// entry that fails, or an xfail entry that passes, fails the test. The report goes to $KMIP_CONFORMANCE_REPORT.
func TestOASISConformance(t *testing.T) {
	entries, _ := loadManifestFiles(t)
	vectors, err := LoadCorpus(CorpusDir)
	require.NoError(t, err)
	byID := map[string]Vector{}
	for _, v := range vectors {
		byID[v.ID] = v
	}

	target := inProcessTarget(t)
	var mu sync.Mutex
	results := make([]Result, 0, len(entries))
	t.Run("vectors", func(t *testing.T) {
		for _, e := range entries {
			t.Run(e.ID, func(t *testing.T) {
				t.Parallel()
				v, ok := byID[e.ID]
				require.True(t, ok)
				r := Run(context.Background(), v, e.Lenient, target, time.Now)
				mu.Lock()
				results = append(results, r)
				mu.Unlock()

				switch {
				case e.Status == StatusPass && r.Outcome != OutcomePass:
					t.Errorf("%s is pass in the manifest but fails: %+v %s", e.ID, r.Diff, r.Err)
				case e.Status == StatusXfail && r.Outcome == OutcomePass:
					t.Errorf("update the manifest: %s passes", e.ID)
				}
			})
		}
	})

	report := BuildReport(entries, results)
	dir := os.Getenv("KMIP_CONFORMANCE_REPORT")
	if dir == "" {
		dir = t.TempDir()
	}
	require.NoError(t, report.Write(dir))
	t.Logf("KMIP conformance report written to %s", dir)

	pass, unexpected, passInManifest := 0, 0, 0
	for _, e := range entries {
		if e.Status == StatusPass {
			passInManifest++
		}
	}
	for _, v := range report.Vectors {
		if v.Outcome == OutcomePass {
			pass++
		}
		if v.Unexpected {
			unexpected++
		}
	}
	assert.Len(t, report.Vectors, 203)
	assert.Equal(t, passInManifest, pass, "every pass entry of the manifest passes, and only those")
	assert.Equal(t, 0, unexpected)
	assert.ElementsMatch(t, []kmip.Operation{kmip.OpCreate, kmip.OpCreateKeyPair, kmip.OpActivate, kmip.OpRevoke,
		kmip.OpDestroy, kmip.OpCheck, kmip.OpGetAttributes, kmip.OpGetAttributeList, kmip.OpEncrypt, kmip.OpDecrypt,
		kmip.OpSign, kmip.OpSignatureVerify}, target.Capabilities().Operations, "the C3 and C4 handlers are registered")
}
