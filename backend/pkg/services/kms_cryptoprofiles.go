package services

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/keypolicy"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
)

var errCryptoProfilesUnavailable = errors.New("crypto profile storage not configured")

func (svc *KMSServiceBackend) profileRepo() (storage.CryptoProfileRepo, error) {
	if svc.cryptoProfiles == nil {
		return nil, errCryptoProfilesUnavailable
	}
	return svc.cryptoProfiles, nil
}

// withBlockedRules sets the rules of p the system policy currently restricts (computed, never stored).
func (svc *KMSServiceBackend) withBlockedRules(p *models.CryptoProfile) *models.CryptoProfile {
	p.BlockedRules = keypolicy.Blocked(svc.restricted, p.AllowedAlgorithms)
	if p.BlockedRules == nil {
		p.BlockedRules = []models.AlgorithmRule{}
	}
	if p.AllowedAlgorithms == nil {
		p.AllowedAlgorithms = []models.AlgorithmRule{}
	}
	return p
}

func validateCryptoProfile(name string, rules []models.AlgorithmRule) error {
	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("%w: a crypto profile needs a name", errs.ErrValidateBadRequest)
	}
	return keypolicy.Validate(rules)
}

func (svc *KMSServiceBackend) GetCryptoProfiles(ctx context.Context, input services.GetCryptoProfilesInput) (string, error) {
	repo, err := svc.profileRepo()
	if err != nil {
		return "", err
	}
	return repo.SelectAll(ctx, storage.StorageListRequest[models.CryptoProfile]{
		ExhaustiveRun: input.ExhaustiveRun,
		QueryParams:   input.QueryParameters,
		ApplyFunc: func(p models.CryptoProfile) {
			if input.ApplyFunc != nil {
				input.ApplyFunc(*svc.withBlockedRules(&p))
			}
		},
	})
}

func (svc *KMSServiceBackend) GetCryptoProfile(ctx context.Context, input services.GetCryptoProfileInput) (*models.CryptoProfile, error) {
	repo, err := svc.profileRepo()
	if err != nil {
		return nil, err
	}
	found, p, err := repo.SelectExistsByID(ctx, input.ID)
	if err != nil {
		chelpers.ConfigureLogger(ctx, svc.logger).Errorf("could not read crypto profile %s: %s", input.ID, err)
		return nil, errors.New("could not read the crypto profile")
	}
	if !found {
		return nil, fmt.Errorf("%w: %s", errs.ErrCryptoProfileNotFound, input.ID)
	}
	return svc.withBlockedRules(p), nil
}

func (svc *KMSServiceBackend) CreateCryptoProfile(ctx context.Context, input services.CreateCryptoProfileInput) (*models.CryptoProfile, error) {
	repo, err := svc.profileRepo()
	if err != nil {
		return nil, err
	}
	if err := validateCryptoProfile(input.Name, input.AllowedAlgorithms); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	p, err := repo.Insert(ctx, &models.CryptoProfile{ID: uuid.NewString(), Name: strings.TrimSpace(input.Name),
		Description: input.Description, AllowedAlgorithms: input.AllowedAlgorithms, CreatedAt: now, UpdatedAt: now})
	if err != nil {
		return nil, err
	}
	return svc.withBlockedRules(p), nil
}

func (svc *KMSServiceBackend) UpdateCryptoProfile(ctx context.Context, input services.UpdateCryptoProfileInput) (*models.CryptoProfile, error) {
	current, err := svc.GetCryptoProfile(ctx, services.GetCryptoProfileInput{ID: input.ID})
	if err != nil {
		return nil, err
	}
	if err := validateCryptoProfile(input.Name, input.AllowedAlgorithms); err != nil {
		return nil, err
	}
	current.Name = strings.TrimSpace(input.Name)
	current.Description = input.Description
	current.AllowedAlgorithms = input.AllowedAlgorithms
	current.UpdatedAt = time.Now().UTC()
	p, err := svc.cryptoProfiles.Update(ctx, current)
	if err != nil {
		return nil, err
	}
	return svc.withBlockedRules(p), nil
}

func (svc *KMSServiceBackend) DeleteCryptoProfile(ctx context.Context, input services.DeleteCryptoProfileInput) error {
	repo, err := svc.profileRepo()
	if err != nil {
		return err
	}
	return repo.Delete(ctx, input.ID)
}
