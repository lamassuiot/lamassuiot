package services

import (
	"context"
	"fmt"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/lifecycle"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
)

// guardObject reads the object and runs the usage guard on it.
func (svc *KMSServiceBackend) guardObject(ctx context.Context, objectID string, op kmip.Operation, purpose kmip.UsageMask) (*models.ManagedObject, error) {
	found, o, err := svc.kmsStorage.SelectObject(ctx, objectID)
	if err != nil {
		return nil, svc.internalError(ctx, err, "could not read key "+objectID)
	}
	if !found {
		return nil, fmt.Errorf("%w: %s", errs.ErrKeyNotFound, objectID)
	}
	lo, err := lifecycleObject(o)
	if err != nil {
		return nil, err
	}
	if err := lifecycle.Allow(lo, op, purpose, time.Now()); err != nil {
		return nil, lifecycleError(err)
	}
	return o, nil
}

func (svc *KMSServiceBackend) guard(ctx context.Context, objectID string, op kmip.Operation, purpose kmip.UsageMask) error {
	_, err := svc.guardObject(ctx, objectID, op, purpose)
	return err
}

// guardSign runs the guard for a Sign by the key's private object, then consumes its usage limits, if it has any,
// before the engine signs (D6): a limit is never exceeded, and a failed signature does not give the unit back.
func (svc *KMSServiceBackend) guardSign(ctx context.Context, key *models.Key, purpose kmip.UsageMask, messageLen int) error {
	o, err := svc.guardObject(ctx, key.ID, kmip.OpSign, purpose)
	if err != nil {
		return err
	}
	if o.UsageLimits == nil {
		return nil
	}
	err = svc.kmsStorage.ConsumeUsage(ctx, o.ID, func(locked *models.ManagedObject) (*kmip.UsageLimits, error) {
		lo, err := lifecycleObject(locked)
		if err != nil {
			return nil, err
		}
		if err := lifecycle.Allow(lo, kmip.OpSign, purpose, time.Now()); err != nil {
			return nil, lifecycleError(err)
		}
		units := int64(1)
		if lo.Limits != nil && lo.Limits.Unit == kmip.UnitByte {
			units = int64(messageLen)
		}
		next, err := lifecycle.Consume(lo, units)
		if err != nil {
			return nil, lifecycleError(err)
		}
		return next.Limits, nil
	})
	if err != nil {
		return svc.internalError(ctx, err, "could not use key "+o.ID)
	}
	return nil
}
