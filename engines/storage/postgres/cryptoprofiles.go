package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/sirupsen/logrus"
	"gorm.io/gorm"
)

type PostgresCryptoProfileStorage struct {
	querier *DBQuerier[models.CryptoProfile]
}

func NewCryptoProfileRepository(logger *logrus.Entry, db *gorm.DB) (storage.CryptoProfileRepo, error) {
	querier, err := TableQuery(logger, db, "crypto_profiles", "id", models.CryptoProfile{})
	if err != nil {
		return nil, err
	}
	return &PostgresCryptoProfileStorage{querier: querier}, nil
}

func (db *PostgresCryptoProfileStorage) SelectAll(ctx context.Context, req storage.StorageListRequest[models.CryptoProfile]) (string, error) {
	return db.querier.SelectAll(ctx, req.QueryParams, []GormExtraOps{}, req.ExhaustiveRun, req.ApplyFunc)
}

func (db *PostgresCryptoProfileStorage) SelectExistsByID(ctx context.Context, id string) (bool, *models.CryptoProfile, error) {
	return db.querier.SelectExists(ctx, id, nil)
}

func (db *PostgresCryptoProfileStorage) Insert(ctx context.Context, p *models.CryptoProfile) (*models.CryptoProfile, error) {
	normalizeCryptoProfile(p)
	out, err := db.querier.Insert(ctx, p, p.ID)
	return out, cryptoProfileWriteError(err)
}

func (db *PostgresCryptoProfileStorage) Update(ctx context.Context, p *models.CryptoProfile) (*models.CryptoProfile, error) {
	normalizeCryptoProfile(p)
	out, err := db.querier.Update(ctx, p, p.ID)
	return out, cryptoProfileWriteError(err)
}

func (db *PostgresCryptoProfileStorage) Delete(ctx context.Context, id string) error {
	return cryptoProfileWriteError(db.querier.Delete(ctx, id))
}

// normalizeCryptoProfile stores a profile without rules as an empty list, never as JSON null.
func normalizeCryptoProfile(p *models.CryptoProfile) {
	if p.AllowedAlgorithms == nil {
		p.AllowedAlgorithms = []models.AlgorithmRule{}
	}
}

// cryptoProfileWriteError maps constraint violations to the crypto profile errors, without the violation's detail.
func cryptoProfileWriteError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return errs.ErrCryptoProfileNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505":
			return errs.ErrCryptoProfileNameExists
		case "23503":
			return errs.ErrCryptoProfileInUse
		}
	}
	if errors.Is(err, gorm.ErrDuplicatedKey) {
		return errs.ErrCryptoProfileNameExists
	}
	if errors.Is(err, gorm.ErrForeignKeyViolated) {
		return errs.ErrCryptoProfileInUse
	}
	return err
}
