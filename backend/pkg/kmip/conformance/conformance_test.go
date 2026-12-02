package conformance

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/assemblers/tests"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/kmip/dispatch"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/kmip/ops"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/engines/storage/postgres"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// inProcessTarget is the dispatcher over the KMS core, every item allowed (test-only): Postgres and the filesystem
// engine in Docker, the C3 handlers registered. The capabilities are the object types and algorithms that engine holds.
func inProcessTarget(t *testing.T) Target {
	server, err := tests.TestServiceBuilder{}.WithDatabase(postgres.KMS_SCHEMA, postgres.CA_SCHEMA).Build(t)
	require.NoError(t, err)
	d := dispatch.New(dispatch.WithAuthorizer(dispatch.AllowAll))
	ops.Register(d, server.KMS.Service)
	return NewInProcess(d, Capabilities{
		ObjectTypes: []kmip.ObjectType{kmip.PrivateKey, kmip.PublicKey},
		Algorithms:  []kmip.CryptographicAlgorithm{kmip.RSA, kmip.ECDSA},
	})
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

	pass, unexpected := 0, 0
	for _, v := range report.Vectors {
		if v.Outcome == OutcomePass {
			pass++
		}
		if v.Unexpected {
			unexpected++
		}
	}
	assert.Len(t, report.Vectors, 203)
	assert.Equal(t, 0, pass, "C3 registers no Create: every vector starts with one")
	assert.Equal(t, 0, unexpected)
	assert.ElementsMatch(t, []kmip.Operation{kmip.OpActivate, kmip.OpRevoke, kmip.OpDestroy, kmip.OpCheck,
		kmip.OpGetAttributes, kmip.OpGetAttributeList}, target.Capabilities().Operations, "the C3 handlers are registered")
}
