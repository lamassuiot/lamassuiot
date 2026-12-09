package services

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/cryptoengines"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/lifecycle"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
)

// lifecycleObject is what the state machine needs of a stored object.
func lifecycleObject(o *models.ManagedObject) (lifecycle.Object, error) {
	objectType, err := kmip.ParseObjectType(o.ObjectType)
	if err != nil {
		return lifecycle.Object{}, err
	}
	state, err := kmip.ParseState(o.State)
	if err != nil {
		return lifecycle.Object{}, err
	}
	return lifecycle.Object{
		Type: objectType, State: state, Mask: kmip.UsageMask(o.UsageMask), Reason: o.RevocationReason, Limits: o.UsageLimits,
		Dates: lifecycle.Dates{
			Initial: o.InitialDate, Activation: o.ActivationDate, Deactivation: o.DeactivationDate, Destroy: o.DestroyDate,
			CompromiseOccurrence: o.CompromiseOccurrenceDate, Compromise: o.CompromiseDate, LastChange: o.LastChangeDate,
			OriginalCreation: o.OriginalCreationDate,
		},
	}, nil
}

// withLifecycle returns a copy of o carrying the state, mask, dates, reason and limits of l.
func withLifecycle(o *models.ManagedObject, l lifecycle.Object) *models.ManagedObject {
	c := *o
	c.State, c.UsageMask, c.RevocationReason, c.UsageLimits = l.State.String(), int(l.Mask), l.Reason, l.Limits
	c.ActivationDate, c.DeactivationDate, c.DestroyDate = l.Dates.Activation, l.Dates.Deactivation, l.Dates.Destroy
	c.CompromiseOccurrenceDate, c.CompromiseDate, c.LastChangeDate = l.Dates.CompromiseOccurrence, l.Dates.Compromise, l.Dates.LastChange
	return &c
}

// lifecycleError maps the state machine's errors to the KMS errors.
func lifecycleError(err error) error {
	switch {
	case errors.Is(err, lifecycle.ErrWrongState):
		return fmt.Errorf("%w: %w", errs.ErrKeyWrongState, err)
	case errors.Is(err, lifecycle.ErrObjectDestroyed):
		return fmt.Errorf("%w: %w", errs.ErrKeyDestroyed, err)
	case errors.Is(err, lifecycle.ErrIncompatibleUsageMask):
		return fmt.Errorf("%w: %w", errs.ErrKeyUsageNotAllowed, err)
	case errors.Is(err, lifecycle.ErrUsageLimitExceeded):
		return fmt.Errorf("%w: %w", errs.ErrKeyUsageLimitExceeded, err)
	case errors.Is(err, lifecycle.ErrInvalidRevocation):
		return fmt.Errorf("%w: %w", errs.ErrValidateBadRequest, err)
	}
	return err
}

// kmsErrors are the errors whose text the caller may see: they name keys and states, never engines or databases.
var kmsErrors = []error{errs.ErrKeyNotFound, errs.ErrValidateBadRequest, errs.ErrKeyInUse, errs.ErrKeyStateChanged,
	errs.ErrKeyWrongState, errs.ErrKeyDestroyed, errs.ErrKeyUsageNotAllowed, errs.ErrKeyUsageLimitExceeded,
	errs.ErrBadCryptographicParameters, errs.ErrFeatureNotSupported, errs.ErrCryptographicFailure}

// internalError logs err and returns message alone, unless err is one of kmsErrors: the text of storage and engine
// errors can carry hosts, URLs or ARNs (as in ImportKey).
func (svc *KMSServiceBackend) internalError(ctx context.Context, err error, message string) error {
	for _, known := range kmsErrors {
		if errors.Is(err, known) {
			return err
		}
	}
	chelpers.ConfigureLogger(ctx, svc.logger).Errorf("%s: %s", message, err)
	return errors.New(message)
}

// actionTarget resolves what a lifecycle operation acts on: the objects of the key (Identifier) or the one object
// (ObjectID).
func (svc *KMSServiceBackend) actionTarget(ctx context.Context, in services.KeyActionInput) ([]*models.ManagedObject, error) {
	if (in.Identifier == "") == (in.ObjectID == "") {
		return nil, fmt.Errorf("%w: give either a key identifier or an object id", errs.ErrValidateBadRequest)
	}
	ids := []string{in.ObjectID}
	if in.Identifier != "" {
		key, err := svc.GetKey(ctx, services.GetKeyInput{Identifier: in.Identifier})
		if err != nil {
			return nil, err
		}
		ids = []string{key.ID}
		if key.PublicKeyID != "" && key.PublicKeyID != key.ID {
			ids = append(ids, key.PublicKeyID)
		}
	}
	objects := make([]*models.ManagedObject, 0, len(ids))
	for _, id := range ids {
		found, o, err := svc.kmsStorage.SelectObject(ctx, id)
		if err != nil {
			return nil, svc.internalError(ctx, err, "could not read key "+id)
		}
		if !found {
			return nil, fmt.Errorf("%w: %s", errs.ErrKeyNotFound, id)
		}
		objects = append(objects, o)
	}
	return objects, nil
}

// rowOf re-reads the key row the action touched.
func (svc *KMSServiceBackend) rowOf(ctx context.Context, objects []*models.ManagedObject) (*models.Key, error) {
	found, key, err := svc.kmsStorage.SelectExistsByObjectID(ctx, objects[0].ID)
	if err != nil {
		return nil, svc.internalError(ctx, err, "could not read key "+objects[0].ID)
	}
	if !found {
		return nil, fmt.Errorf("%w: %s", errs.ErrKeyNotFound, objects[0].ID)
	}
	return key, nil
}

// objectRef is the reference the engine of a stored private or symmetric object knows it by.
func objectRef(o *models.ManagedObject) cryptoengines.KeyRef {
	alg, _ := kmipAlgorithm(o.Algorithm)
	objectType := kmip.PrivateKey
	if o.ObjectType == kmip.SymmetricKey.String() {
		objectType = kmip.SymmetricKey
	}
	return cryptoengines.KeyRef{ID: o.ID, EngineKeyID: o.EngineKeyID, ObjectType: objectType, Algorithm: alg, Length: o.Length}
}

// isDestroyedState reports whether s is one of the destroyed states, from which no REST operation moves an object.
func isDestroyedState(s kmip.State) bool {
	return s == kmip.StateDestroyed || s == kmip.StateDestroyedCompromised
}

// applyEvent runs ev on every target object and writes the result in one transaction.
func (svc *KMSServiceBackend) applyEvent(ctx context.Context, in services.KeyActionInput, ev lifecycle.Event) (*models.Key, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)
	objects, err := svc.actionTarget(ctx, in)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	changes := make([]storage.StateChange, 0, len(objects))
	var destroy func() error
	var refused error
	for _, o := range objects {
		current, err := lifecycleObject(o)
		if err != nil {
			return nil, err
		}
		next, err := lifecycle.Apply(current, ev, now)
		if err != nil {
			// A KMIP client may have destroyed one half of a pair alone: a REST call on the key then acts on the half
			// that is left (PR review F6). It fails when no object can take the transition.
			if in.Identifier != "" && len(objects) > 1 && isDestroyedState(lifecycle.Effective(current, now)) {
				lFunc.Infof("object %s is already %s: the operation acts on the rest of the key", o.ID, o.State)
				refused = err
				continue
			}
			lFunc.Infof("lifecycle operation refused on object %s (%s): %s", o.ID, o.State, err)
			return nil, lifecycleError(err)
		}
		changes = append(changes, storage.StateChange{Object: withLifecycle(o, next), From: o.State})
		holdsMaterial := o.ObjectType == kmip.PrivateKey.String() || o.ObjectType == kmip.SymmetricKey.String()
		if ev.Kind == lifecycle.EventDestroy && holdsMaterial && o.EngineID != "" {
			backend, ok := svc.backends[o.EngineID]
			if !ok {
				return nil, fmt.Errorf("engine with id %s not found", o.EngineID)
			}
			ref := objectRef(o)
			destroy = func() error { return backend.Destroy(ctx, ref) }
		}
	}

	if len(changes) == 0 {
		return nil, lifecycleError(refused)
	}

	// D1: every Revoke and Destroy is refused while a CA still needs the key.
	opts := storage.UpdateStateOptions{RefuseInUse: ev.Kind == lifecycle.EventRevoke || ev.Kind == lifecycle.EventDestroy}
	if err := svc.kmsStorage.UpdateState(ctx, changes, opts, destroy); err != nil {
		if errors.Is(err, errs.ErrKeyInUse) || errors.Is(err, errs.ErrKeyStateChanged) {
			lFunc.Infof("lifecycle operation on %s refused: %s", objects[0].ID, err)
			return nil, err
		}
		return nil, svc.internalError(ctx, err, "could not change the state of key "+objects[0].ID)
	}
	lFunc.Infof("key %s is now %s", objects[0].ID, changes[0].Object.State)
	return svc.rowOf(ctx, objects)
}

func (svc *KMSServiceBackend) ActivateKey(ctx context.Context, input services.KeyActionInput) (*models.Key, error) {
	return svc.applyEvent(ctx, input, lifecycle.Event{Kind: lifecycle.EventActivate})
}

func (svc *KMSServiceBackend) RevokeKey(ctx context.Context, input services.RevokeKeyInput) (*models.Key, error) {
	if err := kmsValidator.Struct(input); err != nil {
		return nil, fmt.Errorf("%w: %s", errs.ErrValidateBadRequest, err)
	}
	return svc.applyEvent(ctx, input.KeyActionInput, lifecycle.Event{
		Kind:                 lifecycle.EventRevoke,
		Reason:               kmip.RevocationReason{Code: input.Reason, Message: input.Message},
		CompromiseOccurrence: input.CompromiseOccurrenceDate,
	})
}

func (svc *KMSServiceBackend) DestroyKey(ctx context.Context, input services.KeyActionInput) (*models.Key, error) {
	return svc.applyEvent(ctx, input, lifecycle.Event{Kind: lifecycle.EventDestroy})
}
