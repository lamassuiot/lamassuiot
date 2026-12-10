package assemblers

import (
	"context"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/keypolicy"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

// switchingPolicy serves policy a until switchTo is called, then b, and fires the registered callbacks as the CA's
// gate does when a refresh finds a new hash.
type switchingPolicy struct {
	mu        sync.Mutex
	current   models.CryptoPolicy
	callbacks []func(models.CryptoPolicy)
}

func (s *switchingPolicy) CryptoPolicy(context.Context) (*models.CryptoPolicy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.current
	return &p, nil
}

func (s *switchingPolicy) OnCryptoPolicyChange(fn func(models.CryptoPolicy)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.callbacks = append(s.callbacks, fn)
}

func (s *switchingPolicy) switchTo(p models.CryptoPolicy) {
	s.mu.Lock()
	s.current = p
	callbacks := append([]func(models.CryptoPolicy){}, s.callbacks...)
	s.mu.Unlock()
	for _, fn := range callbacks {
		fn(p)
	}
}

type memState struct {
	mu    sync.Mutex
	state *models.CryptoPolicyState
}

func (m *memState) Get(context.Context) (*models.CryptoPolicyState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state, nil
}
func (m *memState) Set(_ context.Context, s models.CryptoPolicyState) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state = &s
	return nil
}
func (m *memState) TryLock(context.Context) (func(), bool, error) { return func() {}, true, nil }

// pagingCerts lists no certificate; its first page switches the policy, as an operator relaxing it during the first run.
type pagingCerts struct {
	storage.CertificatesRepo
	once   sync.Once
	onPage func()
}

func (p *pagingCerts) SelectAll(context.Context, storage.StorageListRequest[models.Certificate]) (string, error) {
	p.once.Do(p.onPage)
	return "", nil
}

type emptyCAs struct{ storage.CACertificatesRepo }

func (emptyCAs) SelectAll(context.Context, storage.StorageListRequest[models.CACertificate]) (string, error) {
	return "", nil
}

func policyFor(rules []models.AlgorithmRule) models.CryptoPolicy {
	return models.CryptoPolicy{RestrictedAlgorithms: rules, Hash: keypolicy.Hash(rules), Baseline: keypolicy.BaselineV4}
}

// A policy change during the CA's first recompute is applied once that run ends, not dropped until the next restart.
func TestRecomputeCAMarksAppliesAPolicyChangedDuringTheFirstRun(t *testing.T) {
	strict, relaxed := policyFor(keypolicy.DefaultRestricted()), policyFor([]models.AlgorithmRule{})
	source := &switchingPolicy{current: strict}
	state := &memState{}
	certs := &pagingCerts{onPage: func() { source.switchTo(relaxed) }}
	logger := logrus.New()
	logger.SetOutput(io.Discard)

	go recomputeCAMarks(logrus.NewEntry(logger), source, nil, emptyCAs{}, certs, state,
		config.CryptoMarksRecompute{BatchSize: 10, Pause: time.Millisecond})

	require.Eventually(t, func() bool {
		s, _ := state.Get(context.Background())
		return s != nil && s.PolicyHash == relaxed.Hash
	}, 5*time.Second, 10*time.Millisecond)
}
