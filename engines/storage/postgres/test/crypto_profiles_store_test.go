package postgrestest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	"github.com/lamassuiot/lamassuiot/v4/engines/storage/postgres"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCryptoPolicyStores(t *testing.T) (storage.CryptoProfileRepo, storage.CryptoPolicyStateRepo) {
	t.Helper()
	cfg, suite := BeforeSuite([]string{postgres.KMS_SCHEMA}, false)
	t.Cleanup(suite.AfterSuite)
	logger := helpers.SetupLogger(config.Info, "PostgreSQL", "Test")
	require.NoError(t, postgres.MigrateDatabase(logger, cfg, postgres.KMS_SCHEMA))
	profiles, err := postgres.NewCryptoProfileRepository(logger, suite.DB[postgres.KMS_SCHEMA])
	require.NoError(t, err)
	state := postgres.NewCryptoPolicyStateRepository(suite.DB[postgres.KMS_SCHEMA], "lamassu.kms.crypto_policy_recompute")
	return profiles, state
}

func TestCryptoProfileStoreRoundTrip(t *testing.T) {
	profiles, _ := newCryptoPolicyStores(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	p := &models.CryptoProfile{ID: "cp-1", Name: "iot", Description: "devices", CreatedAt: now, UpdatedAt: now,
		AllowedAlgorithms: []models.AlgorithmRule{{Algorithm: "ECDSA", MinSize: 384}, {Algorithm: "RSA", Sizes: []int{3072, 4096}}}}
	_, err := profiles.Insert(ctx, p)
	require.NoError(t, err)

	found, got, err := profiles.SelectExistsByID(ctx, "cp-1")
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, p.AllowedAlgorithms, got.AllowedAlgorithms)
	assert.Equal(t, "devices", got.Description)

	found, _, err = profiles.SelectExistsByID(ctx, "missing")
	require.NoError(t, err)
	assert.False(t, found)

	_, err = profiles.Insert(ctx, &models.CryptoProfile{ID: "cp-2", Name: "iot", CreatedAt: now, UpdatedAt: now})
	assert.True(t, errors.Is(err, errs.ErrCryptoProfileNameExists), err)

	got.AllowedAlgorithms = []models.AlgorithmRule{{Algorithm: "AES", MinSize: 256}}
	got.UpdatedAt = now.Add(time.Minute)
	_, err = profiles.Update(ctx, got)
	require.NoError(t, err)
	_, got, err = profiles.SelectExistsByID(ctx, "cp-1")
	require.NoError(t, err)
	assert.Equal(t, []models.AlgorithmRule{{Algorithm: "AES", MinSize: 256}}, got.AllowedAlgorithms)

	_, err = profiles.Insert(ctx, &models.CryptoProfile{ID: "cp-3", Name: "line", CreatedAt: now, UpdatedAt: now})
	require.NoError(t, err)
	got.Name = "line"
	_, err = profiles.Update(ctx, got)
	assert.True(t, errors.Is(err, errs.ErrCryptoProfileNameExists), err)

	var names []string
	_, err = profiles.SelectAll(ctx, storage.StorageListRequest[models.CryptoProfile]{ExhaustiveRun: true,
		QueryParams: &resources.QueryParameters{}, ApplyFunc: func(p models.CryptoProfile) { names = append(names, p.Name) }})
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"iot", "line"}, names)

	require.NoError(t, profiles.Delete(ctx, "cp-3"))
	assert.True(t, errors.Is(profiles.Delete(ctx, "cp-3"), errs.ErrCryptoProfileNotFound))
}

func TestCryptoPolicyStateStore(t *testing.T) {
	_, state := newCryptoPolicyStores(t)
	ctx := context.Background()

	s, err := state.Get(ctx)
	require.NoError(t, err)
	assert.Nil(t, s)

	require.NoError(t, state.Set(ctx, models.CryptoPolicyState{PolicyHash: "h1", Baseline: "v4", AppliedAt: time.Now()}))
	require.NoError(t, state.Set(ctx, models.CryptoPolicyState{PolicyHash: "h2", Baseline: "v4", AppliedAt: time.Now()}))
	s, err = state.Get(ctx)
	require.NoError(t, err)
	require.NotNil(t, s)
	assert.Equal(t, "h2", s.PolicyHash)
	assert.Equal(t, "v4", s.Baseline)

	unlock, acquired, err := state.TryLock(ctx)
	require.NoError(t, err)
	require.True(t, acquired)
	_, again, err := state.TryLock(ctx)
	require.NoError(t, err)
	assert.False(t, again, "a second holder must not get the lock")
	unlock()
	unlock2, acquired, err := state.TryLock(ctx)
	require.NoError(t, err)
	assert.True(t, acquired)
	unlock2()
}
