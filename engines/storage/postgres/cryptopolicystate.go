package postgres

import (
	"context"
	"database/sql/driver"
	"fmt"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"gorm.io/gorm"
)

// Advisory lock names of the crypto marks recompute, one per service.
const (
	KMSCryptoPolicyLock = "lamassu.kms.crypto_policy_recompute"
	CACryptoPolicyLock  = "lamassu.ca.crypto_policy_recompute"
)

type PostgresCryptoPolicyStateStorage struct {
	db       *gorm.DB
	lockName string
}

// NewCryptoPolicyStateRepository stores the state in the crypto_policy_state table of db's schema; lockName names the
// advisory lock that keeps one replica recomputing at a time.
func NewCryptoPolicyStateRepository(db *gorm.DB, lockName string) storage.CryptoPolicyStateRepo {
	return &PostgresCryptoPolicyStateStorage{db: db, lockName: lockName}
}

func (s *PostgresCryptoPolicyStateStorage) Get(ctx context.Context) (*models.CryptoPolicyState, error) {
	var rows []models.CryptoPolicyState
	if err := s.db.WithContext(ctx).Table("crypto_policy_state").Where("id = 1").Limit(1).Find(&rows).Error; err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	return &rows[0], nil
}

func (s *PostgresCryptoPolicyStateStorage) Set(ctx context.Context, st models.CryptoPolicyState) error {
	return s.db.WithContext(ctx).Exec(`INSERT INTO crypto_policy_state (id, policy_hash, baseline, applied_at) VALUES (1, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET policy_hash = EXCLUDED.policy_hash, baseline = EXCLUDED.baseline, applied_at = EXCLUDED.applied_at`,
		st.PolicyHash, st.Baseline, st.AppliedAt).Error
}

// TryLock takes a session-level advisory lock on a dedicated connection, so the lock lives until unlock closes it.
func (s *PostgresCryptoPolicyStateStorage) TryLock(ctx context.Context) (func(), bool, error) {
	sqlDB, err := s.db.DB()
	if err != nil {
		return nil, false, err
	}
	conn, err := sqlDB.Conn(ctx)
	if err != nil {
		return nil, false, err
	}
	var acquired bool
	if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock(hashtext($1))`, s.lockName).Scan(&acquired); err != nil {
		_ = conn.Close()
		return nil, false, fmt.Errorf("could not take the crypto policy lock: %w", err)
	}
	if !acquired {
		_ = conn.Close()
		return func() {}, false, nil
	}
	unlock := func() {
		if _, err := conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock(hashtext($1))`, s.lockName); err != nil {
			// Drop the connection so its session, and the lock, end instead of going back to the pool.
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		}
		_ = conn.Close()
	}
	return unlock, true, nil
}
