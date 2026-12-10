package storage

import (
	"context"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
)

// CryptoProfileRepo stores the crypto profiles (kms schema).
type CryptoProfileRepo interface {
	SelectAll(ctx context.Context, req StorageListRequest[models.CryptoProfile]) (string, error)
	SelectExistsByID(ctx context.Context, id string) (bool, *models.CryptoProfile, error)
	// Insert and Update return errs.ErrCryptoProfileNameExists when another profile has the name.
	Insert(ctx context.Context, p *models.CryptoProfile) (*models.CryptoProfile, error)
	Update(ctx context.Context, p *models.CryptoProfile) (*models.CryptoProfile, error)
	// Delete returns errs.ErrCryptoProfileNotFound for an unknown id and errs.ErrCryptoProfileInUse when an issuance
	// profile references it.
	Delete(ctx context.Context, id string) error
}

// CryptoPolicyStateRepo stores the policy a service last applied to the crypto marks of its objects.
type CryptoPolicyStateRepo interface {
	// Get returns nil, nil when no policy was ever applied.
	Get(ctx context.Context) (*models.CryptoPolicyState, error)
	Set(ctx context.Context, s models.CryptoPolicyState) error
	// TryLock takes the service's recompute lock without waiting; unlock releases it.
	TryLock(ctx context.Context) (unlock func(), acquired bool, err error)
}
