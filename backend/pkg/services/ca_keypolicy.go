package services

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"errors"
	"fmt"
	"maps"
	"sync"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/x509engines"
	"github.com/sirupsen/logrus"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/keypolicy"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
)

// keyPolicyGate is the CA's view of the system crypto policy and the crypto profiles the KMS serves. Both are cached for
// ttl. A failed refresh keeps serving the cached value; before the first successful load the gate refuses (fails
// closed) instead of letting a certificate through unchecked.
type keyPolicyGate struct {
	kms services.KMSService
	ttl time.Duration
	now func() time.Time

	mu       sync.Mutex
	policy   *models.CryptoPolicy
	policyAt time.Time
	profiles map[string]cachedProfile
	onChange []func(models.CryptoPolicy)
}

type cachedProfile struct {
	profile models.CryptoProfile
	at      time.Time
}

func newKeyPolicyGate(kms services.KMSService, ttl time.Duration, now func() time.Time) *keyPolicyGate {
	return &keyPolicyGate{kms: kms, ttl: ttl, now: now, profiles: map[string]cachedProfile{}}
}

// OnHashChange registers fn, called with the new policy when a refresh finds a policy hash different from the cached
// one. The first load does not call it.
func (g *keyPolicyGate) OnHashChange(fn func(models.CryptoPolicy)) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.onChange = append(g.onChange, fn)
}

// Policy returns the system crypto policy, refreshed when the cached copy is older than the TTL.
func (g *keyPolicyGate) Policy(ctx context.Context) (*models.CryptoPolicy, error) {
	g.mu.Lock()
	if g.policy != nil && g.now().Sub(g.policyAt) < g.ttl {
		p := *g.policy
		g.mu.Unlock()
		return &p, nil
	}
	g.mu.Unlock()

	fresh, err := g.kms.GetCryptoPolicy(ctx)

	g.mu.Lock()
	if err != nil || fresh == nil {
		defer g.mu.Unlock()
		if g.policy != nil {
			p := *g.policy
			return &p, nil
		}
		return nil, fmt.Errorf("%w: could not read the system crypto policy from the KMS: %v", errs.ErrCryptoPolicyUnavailable, err)
	}
	changed := g.policy != nil && g.policy.Hash != fresh.Hash
	g.policy, g.policyAt = fresh, g.now()
	callbacks := append([]func(models.CryptoPolicy){}, g.onChange...)
	g.mu.Unlock()

	if changed {
		for _, fn := range callbacks {
			fn(*fresh)
		}
	}
	p := *fresh
	return &p, nil
}

func (g *keyPolicyGate) profile(ctx context.Context, id string) (*models.CryptoProfile, error) {
	g.mu.Lock()
	cached, ok := g.profiles[id]
	g.mu.Unlock()
	if ok && g.now().Sub(cached.at) < g.ttl {
		p := cached.profile
		return &p, nil
	}

	p, err := g.kms.GetCryptoProfile(ctx, services.GetCryptoProfileInput{ID: id})
	if errors.Is(err, errs.ErrCryptoProfileNotFound) {
		g.mu.Lock()
		delete(g.profiles, id)
		g.mu.Unlock()
		// A client error (the CA and EST controllers answer 400), never a skipped check.
		return nil, err
	}
	if err != nil || p == nil {
		if ok {
			p := cached.profile
			return &p, nil
		}
		return nil, fmt.Errorf("%w: could not read crypto profile %s from the KMS: %v", errs.ErrCryptoPolicyUnavailable, id, err)
	}
	g.mu.Lock()
	g.profiles[id] = cachedProfile{profile: *p, at: g.now()}
	g.mu.Unlock()
	return p, nil
}

// keySpec names the family and size of a public key. A key type the policy does not cover gets its own name, so the
// system deny-list lets it through and any crypto profile (an allow-list) refuses it.
func keySpec(pub crypto.PublicKey) (string, int) {
	if alg, size, ok := keypolicy.PublicKeySpec(pub); ok {
		return alg, size
	}
	if _, ok := pub.(ed25519.PublicKey); ok {
		return "Ed25519", 256
	}
	return fmt.Sprintf("%T", pub), 0
}

// Check refuses a public key the system crypto policy restricts and then, when profileID is set, one the crypto profile
// does not allow.
func (g *keyPolicyGate) Check(ctx context.Context, pub crypto.PublicKey, profileID *string) error {
	alg, size := keySpec(pub)
	return g.CheckSpec(ctx, alg, size, derefString(profileID))
}

// CheckSpec is Check for a key that does not exist yet: the CA runs it before asking the KMS to generate one, so a
// refused spec leaves no orphan key behind. The KMS itself only applies the system policy to key creation.
func (g *keyPolicyGate) CheckSpec(ctx context.Context, alg string, size int, profileID string) error {
	policy, err := g.Policy(ctx)
	if err != nil {
		return err
	}
	if err := keypolicy.CheckSystem(policy.RestrictedAlgorithms, alg, size); err != nil {
		return err
	}
	if profileID == "" {
		return nil
	}
	profile, err := g.profile(ctx, profileID)
	if err != nil {
		return err
	}
	return keypolicy.CheckProfile(*profile, alg, size)
}

// Marks returns the crypto marks of a key spec against the current system policy.
func (g *keyPolicyGate) Marks(ctx context.Context, alg string, size int) (map[string]any, error) {
	policy, err := g.Policy(ctx)
	if err != nil {
		return nil, err
	}
	return keypolicy.Marks(policy.RestrictedAlgorithms, alg, size), nil
}

// newX509Engine returns an x509 engine that asks the key policy before certifying any public key.
func (svc *CAServiceBackend) newX509Engine(logger *logrus.Entry) x509engines.X509Engine {
	engine := x509engines.NewX509Engine(logger, svc.vaServerDomains, svc.kmsService)
	if svc.keyPolicy != nil {
		engine = engine.WithKeyPolicy(svc.keyPolicy)
	}
	return engine
}

// withCryptoMarks returns a copy of metadata (or a new map) carrying the crypto marks of pub.
func (svc *CAServiceBackend) withCryptoMarks(ctx context.Context, metadata map[string]any, pub crypto.PublicKey) (map[string]any, error) {
	out := make(map[string]any, len(metadata)+2)
	maps.Copy(out, metadata)
	if svc.keyPolicy == nil {
		return out, nil
	}
	alg, size := keySpec(pub)
	marks, err := svc.keyPolicy.Marks(ctx, alg, size)
	if err != nil {
		return nil, err
	}
	maps.Copy(out, marks)
	return out, nil
}

// checkNewKeySpec refuses, before the KMS generates a key, a spec that the system policy or the crypto profile forbids.
func (svc *CAServiceBackend) checkNewKeySpec(ctx context.Context, alg string, size int, profileID *string) error {
	if svc.keyPolicy == nil {
		return nil
	}
	return svc.keyPolicy.CheckSpec(ctx, alg, size, derefString(profileID))
}

func derefString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// CryptoPolicy returns the system crypto policy the CA applies (cached; see keyPolicyGate).
func (svc *CAServiceBackend) CryptoPolicy(ctx context.Context) (*models.CryptoPolicy, error) {
	if svc.keyPolicy == nil {
		return nil, fmt.Errorf("%w: the CA has no KMS", errs.ErrCryptoPolicyUnavailable)
	}
	return svc.keyPolicy.Policy(ctx)
}

// OnCryptoPolicyChange registers fn, called when a refresh of the cached policy finds a new hash.
func (svc *CAServiceBackend) OnCryptoPolicyChange(fn func(models.CryptoPolicy)) {
	if svc.keyPolicy != nil {
		svc.keyPolicy.OnHashChange(fn)
	}
}

// PublicKeySpec names the family and size of a public key as the crypto policy sees it.
func PublicKeySpec(pub crypto.PublicKey) (string, int) {
	return keySpec(pub)
}
