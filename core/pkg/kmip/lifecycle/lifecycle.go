// Package lifecycle is the KMIP 2.1 state machine of a managed object (§4.57) and the usage guard that runs before every
// operation on it. Functions take and return values: no storage, no engine, no clock of their own.
package lifecycle

import (
	"errors"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
)

var (
	// ErrWrongState: the operation or transition is not allowed in the object's state (Wrong Key Lifecycle State).
	ErrWrongState = errors.New("wrong key lifecycle state")
	// ErrObjectDestroyed: the object's material is destroyed (Object Destroyed).
	ErrObjectDestroyed = errors.New("object destroyed")
	// ErrIncompatibleUsageMask: the object's usage mask does not allow the use (Incompatible Cryptographic Usage Mask).
	ErrIncompatibleUsageMask = errors.New("incompatible cryptographic usage mask")
	// ErrUsageLimitExceeded: the object's usage limits do not cover the use (Usage Limit Exceeded).
	ErrUsageLimitExceeded = errors.New("usage limit exceeded")
	// ErrInvalidRevocation: a Revoke without reason, or with a compromise date and a non-compromise reason (§6.1.44).
	ErrInvalidRevocation = errors.New("invalid revocation")
	// ErrEmptyUsageMask: narrowing would leave the object without any usage; deactivate it instead.
	ErrEmptyUsageMask = errors.New("the usage mask would be empty")
)

// Dates are the lifecycle date attributes of an object (§4); nil = not set.
type Dates struct {
	Initial, Activation, Deactivation, Destroy, CompromiseOccurrence, Compromise, LastChange, OriginalCreation *time.Time
}

// Object is what the state machine and the guard need of a managed object.
type Object struct {
	Type   kmip.ObjectType
	State  kmip.State // as stored; Effective applies the dates
	Mask   kmip.UsageMask
	Dates  Dates
	Reason *kmip.RevocationReason
	Limits *kmip.UsageLimits // nil: the object has no usage limits
}

// EventKind is a lifecycle operation.
type EventKind int

const (
	EventActivate EventKind = iota + 1
	EventRevoke
	EventDestroy
)

// Event is a lifecycle operation with its parameters (Revoke only).
type Event struct {
	Kind                 EventKind
	Reason               kmip.RevocationReason
	CompromiseOccurrence *time.Time
}

// Effective is the state of o at now: a Pre-Active object whose Activation Date has passed is Active, and an Active
// object whose Deactivation Date has passed is Deactivated (§4.57 #4, #6). The stored state is written back with the
// next state change.
func Effective(o Object, now time.Time) kmip.State {
	s := o.State
	if s == kmip.StatePreActive && reached(o.Dates.Activation, now) {
		s = kmip.StateActive
	}
	if s == kmip.StateActive && reached(o.Dates.Deactivation, now) {
		s = kmip.StateDeactivated
	}
	return s
}

func reached(d *time.Time, now time.Time) bool { return d != nil && !d.After(now) }

func isDestroyed(s kmip.State) bool {
	return s == kmip.StateDestroyed || s == kmip.StateDestroyedCompromised
}

// Apply returns o after ev at now, or an error when §4.57 does not allow it. o is not changed.
func Apply(o Object, ev Event, now time.Time) (Object, error) {
	from := Effective(o, now)
	out := o
	out.Dates = o.Dates
	var to kmip.State

	switch ev.Kind {
	case EventActivate:
		if from != kmip.StatePreActive {
			return o, ErrWrongState
		}
		to, out.Dates.Activation = kmip.StateActive, ptr(now)

	case EventRevoke:
		if ev.Reason.Code == 0 || (ev.CompromiseOccurrence != nil && !ev.Reason.Code.IsCompromise()) {
			return o, ErrInvalidRevocation
		}
		if ev.Reason.Code.IsCompromise() {
			switch from {
			case kmip.StatePreActive, kmip.StateActive, kmip.StateDeactivated:
				to = kmip.StateCompromised
			case kmip.StateDestroyed:
				to = kmip.StateDestroyedCompromised
			default:
				return o, ErrWrongState
			}
			out.Dates.Compromise = ptr(now)
			out.Dates.CompromiseOccurrence = ev.CompromiseOccurrence
			if out.Dates.CompromiseOccurrence == nil {
				out.Dates.CompromiseOccurrence = o.Dates.Initial // §6.1.44: SHOULD default to the Initial Date
			}
		} else {
			if from != kmip.StateActive {
				return o, ErrWrongState
			}
			to, out.Dates.Deactivation = kmip.StateDeactivated, ptr(now)
		}
		reason := ev.Reason
		out.Reason = &reason

	case EventDestroy:
		switch from {
		case kmip.StatePreActive, kmip.StateDeactivated:
			to = kmip.StateDestroyed
		case kmip.StateCompromised:
			to = kmip.StateDestroyedCompromised // §4.57 #9
		case kmip.StateDestroyed, kmip.StateDestroyedCompromised:
			return o, ErrObjectDestroyed
		default:
			return o, ErrWrongState
		}
		out.Dates.Destroy = ptr(now)

	default:
		return o, ErrWrongState
	}

	out.State, out.Dates.LastChange = to, ptr(now)
	return out, nil
}

func ptr(t time.Time) *time.Time { return &t }
