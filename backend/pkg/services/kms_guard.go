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
func (svc *KMSServiceBackend) guardObject(ctx context.Context, objectID string, op kmip.Operation) (*models.ManagedObject, error) {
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
	if err := lifecycle.Allow(lo, op, time.Now()); err != nil {
		return nil, lifecycleError(err)
	}
	return o, nil
}

func (svc *KMSServiceBackend) guard(ctx context.Context, objectID string, op kmip.Operation) error {
	_, err := svc.guardObject(ctx, objectID, op)
	return err
}

// guardUse runs the guard for op on the object, then consumes its usage limits, if it has any, before the engine runs
// (C3 D6): a limit is never exceeded, and a failed operation does not give the unit back. Object units consume 1 per
// operation, Byte units inputLen (the message of a Sign, the plaintext of an Encrypt, the ciphertext of a Decrypt).
func (svc *KMSServiceBackend) guardUse(ctx context.Context, objectID string, op kmip.Operation, inputLen int) (*models.ManagedObject, error) {
	o, err := svc.guardObject(ctx, objectID, op)
	if err != nil {
		return nil, err
	}
	if o.UsageLimits == nil {
		return o, nil
	}
	err = svc.kmsStorage.ConsumeUsage(ctx, o.ID, func(locked *models.ManagedObject) (*kmip.UsageLimits, error) {
		lo, err := lifecycleObject(locked)
		if err != nil {
			return nil, err
		}
		if err := lifecycle.Allow(lo, op, time.Now()); err != nil {
			return nil, lifecycleError(err)
		}
		units := int64(1)
		if lo.Limits != nil && lo.Limits.Unit == kmip.UnitByte {
			units = int64(inputLen)
		}
		next, err := lifecycle.Consume(lo, units)
		if err != nil {
			return nil, lifecycleError(err)
		}
		return next.Limits, nil
	})
	if err != nil {
		return nil, svc.internalError(ctx, err, "could not use key "+o.ID)
	}
	return o, nil
}
