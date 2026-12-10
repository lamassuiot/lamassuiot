// Package cryptomarks recomputes the crypto marks (lamassu.io/crypto/deprecated and lamassu.io/crypto/system-compliant)
// of a service's objects when the system crypto policy or the deprecation baseline changed since the last run.
package cryptomarks

import (
	"context"
	"fmt"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/keypolicy"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/sirupsen/logrus"
)

// Object is what the routine needs of a key or a certificate. An object without a spec (an algorithm the policy does
// not cover, such as Ed25519) is left as it is.
type Object struct {
	ID        string
	Algorithm string
	Size      int
	Metadata  map[string]any
}

// Target is one kind of object: Page lists it in batches (next == "" after the last page) and Patch writes the marks
// through the wrapped service, so events and audit records are published.
type Target struct {
	Name  string
	Page  func(ctx context.Context, bookmark string, size int) (objs []Object, next string, err error)
	Patch func(ctx context.Context, id string, patches []models.PatchOperation) error
}

// Summary counts what a run did, per target. Ran is false when another replica holds the lock.
type Summary struct {
	Ran       bool
	Patched   map[string]int
	Unchanged map[string]int
	Failed    map[string]int
}

// Recompute brings the marks of every object up to policy, unless the stored state already matches it. The new state
// is stored only when every patch succeeded, so a failed run is retried on the next start.
func Recompute(ctx context.Context, logger *logrus.Entry, state storage.CryptoPolicyStateRepo, policy models.CryptoPolicy,
	targets []Target, opts config.CryptoMarksRecompute) (Summary, error) {
	opts = opts.WithDefaults()
	sum := Summary{Patched: map[string]int{}, Unchanged: map[string]int{}, Failed: map[string]int{}}

	unlock, acquired, err := state.TryLock(ctx)
	if err != nil {
		return sum, err
	}
	if !acquired {
		logger.Info("crypto marks: another replica is recomputing them")
		return sum, nil
	}
	defer unlock()
	sum.Ran = true

	current, err := state.Get(ctx)
	if err != nil {
		return sum, fmt.Errorf("could not read the crypto policy state: %w", err)
	}
	if current != nil && current.PolicyHash == policy.Hash && current.Baseline == policy.Baseline {
		logger.Debug("crypto marks: up to date with the system crypto policy")
		return sum, nil
	}
	logger.Info("crypto marks: the system crypto policy or the baseline changed, recomputing")

	for _, t := range targets {
		if err := recomputeTarget(ctx, logger, policy, t, opts, &sum); err != nil {
			return sum, err
		}
	}

	failed := 0
	for _, t := range targets {
		logger.Infof("crypto marks: %s: %d updated, %d unchanged, %d failed", t.Name, sum.Patched[t.Name], sum.Unchanged[t.Name], sum.Failed[t.Name])
		failed += sum.Failed[t.Name]
	}
	if failed > 0 {
		logger.Warnf("crypto marks: %d objects could not be updated; the next start retries", failed)
		return sum, nil
	}
	if err := state.Set(ctx, models.CryptoPolicyState{PolicyHash: policy.Hash, Baseline: policy.Baseline, AppliedAt: time.Now().UTC()}); err != nil {
		return sum, fmt.Errorf("could not store the crypto policy state: %w", err)
	}
	return sum, nil
}

func recomputeTarget(ctx context.Context, logger *logrus.Entry, policy models.CryptoPolicy, t Target, opts config.CryptoMarksRecompute, sum *Summary) error {
	bookmark := ""
	for {
		objs, next, err := t.Page(ctx, bookmark, opts.BatchSize)
		if err != nil {
			return fmt.Errorf("could not list %s: %w", t.Name, err)
		}
		for _, o := range objs {
			if o.Algorithm == "" || o.Size == 0 {
				sum.Unchanged[t.Name]++
				continue
			}
			patches := keypolicy.MarkPatches(o.Metadata, keypolicy.Marks(policy.RestrictedAlgorithms, o.Algorithm, o.Size))
			if len(patches) == 0 {
				sum.Unchanged[t.Name]++
				continue
			}
			if err := t.Patch(ctx, o.ID, patches); err != nil {
				logger.Warnf("crypto marks: could not update %s %s: %s", t.Name, o.ID, err)
				sum.Failed[t.Name]++
				continue
			}
			sum.Patched[t.Name]++
		}
		if next == "" {
			return nil
		}
		bookmark = next
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(opts.Pause):
		}
	}
}
