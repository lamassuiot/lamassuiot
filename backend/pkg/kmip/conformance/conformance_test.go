package conformance

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/kmip/dispatch"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// inProcessTarget is the target of CT: the dispatcher with an empty registry, every item allowed. From C3 on, the
// factory builds the KMS core and registers its handlers.
func inProcessTarget(*testing.T) Target {
	return NewInProcess(dispatch.New(dispatch.WithAuthorizer(dispatch.AllowAll)), Capabilities{})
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

	var mu sync.Mutex
	results := make([]Result, 0, len(entries))
	t.Run("vectors", func(t *testing.T) {
		for _, e := range entries {
			t.Run(e.ID, func(t *testing.T) {
				t.Parallel()
				v, ok := byID[e.ID]
				require.True(t, ok)
				r := Run(context.Background(), v, e.Lenient, inProcessTarget(t), time.Now)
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
	assert.Equal(t, 0, pass, "CT registers no handler")
	assert.Equal(t, 0, unexpected)
}
