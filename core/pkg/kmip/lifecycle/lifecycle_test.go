package lifecycle

import (
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	t0  = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now = time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
)

func object(s kmip.State) Object {
	return Object{Type: kmip.PrivateKey, State: s, Mask: kmip.UsageSign | kmip.UsageCertificateSign | kmip.UsageCRLSign,
		Dates: Dates{Initial: ptr(t0)}}
}

var (
	activate      = Event{Kind: EventActivate}
	compromise    = Event{Kind: EventRevoke, Reason: kmip.RevocationReason{Code: kmip.RevocationKeyCompromise}}
	cessation     = Event{Kind: EventRevoke, Reason: kmip.RevocationReason{Code: kmip.RevocationCessationOfOperation, Message: "retired"}}
	destroy       = Event{Kind: EventDestroy}
	allStates     = []kmip.State{kmip.StatePreActive, kmip.StateActive, kmip.StateDeactivated, kmip.StateCompromised, kmip.StateDestroyed, kmip.StateDestroyedCompromised}
	allEvents     = map[string]Event{"activate": activate, "compromise": compromise, "revoke": cessation, "destroy": destroy}
	allowedByStep = map[string]kmip.State{ // the ten transitions of §4.57 (#1 is Create): "from/event" → to
		"PreActive/destroy":      kmip.StateDestroyed,            // #2
		"PreActive/compromise":   kmip.StateCompromised,          // #3
		"PreActive/activate":     kmip.StateActive,               // #4
		"Active/compromise":      kmip.StateCompromised,          // #5
		"Active/revoke":          kmip.StateDeactivated,          // #6
		"Deactivated/destroy":    kmip.StateDestroyed,            // #7
		"Deactivated/compromise": kmip.StateCompromised,          // #8
		"Compromised/destroy":    kmip.StateDestroyedCompromised, // #9
		"Destroyed/compromise":   kmip.StateDestroyedCompromised, // #10
	}
)

func TestApplyTransitions(t *testing.T) {
	for key, to := range allowedByStep {
		t.Run(key, func(t *testing.T) {
			var from kmip.State
			var evName string
			for _, s := range allStates {
				for name, ev := range allEvents {
					if s.String()+"/"+name != key {
						continue
					}
					from, evName = s, name
					got, err := Apply(object(from), ev, now)
					require.NoError(t, err)
					assert.Equal(t, to, got.State)
					assert.Equal(t, now, *got.Dates.LastChange)
					switch evName {
					case "activate":
						assert.Equal(t, now, *got.Dates.Activation)
					case "revoke":
						assert.Equal(t, now, *got.Dates.Deactivation)
						assert.Equal(t, &cessation.Reason, got.Reason)
					case "compromise":
						assert.Equal(t, now, *got.Dates.Compromise)
						assert.Equal(t, &compromise.Reason, got.Reason)
					case "destroy":
						assert.Equal(t, now, *got.Dates.Destroy)
					}
				}
			}
			require.NotZero(t, from, "the table names a state and an event")
		})
	}
}

func TestApplyRejectsEveryOtherTransition(t *testing.T) {
	for _, s := range allStates {
		for name, ev := range allEvents {
			if _, ok := allowedByStep[s.String()+"/"+name]; ok {
				continue
			}
			t.Run(s.String()+"/"+name, func(t *testing.T) {
				o := object(s)
				_, err := Apply(o, ev, now)
				if name == "destroy" && (s == kmip.StateDestroyed || s == kmip.StateDestroyedCompromised) {
					assert.ErrorIs(t, err, ErrObjectDestroyed)
					return
				}
				assert.ErrorIs(t, err, ErrWrongState)
			})
		}
	}
}

func TestApplyDoesNotChangeTheInput(t *testing.T) {
	o := object(kmip.StatePreActive)
	_, err := Apply(o, activate, now)
	require.NoError(t, err)
	assert.Equal(t, kmip.StatePreActive, o.State)
	assert.Nil(t, o.Dates.Activation)
}

func TestRevokeCompromiseOccurrenceDefaultsToInitialDate(t *testing.T) {
	got, err := Apply(object(kmip.StateActive), compromise, now)
	require.NoError(t, err)
	assert.Equal(t, t0, *got.Dates.CompromiseOccurrence)

	when := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	ev := compromise
	ev.CompromiseOccurrence = &when
	got, err = Apply(object(kmip.StateActive), ev, now)
	require.NoError(t, err)
	assert.Equal(t, when, *got.Dates.CompromiseOccurrence)
}

func TestRevokeNonCompromiseWithOccurrenceDateIsInvalid(t *testing.T) {
	ev := cessation
	ev.CompromiseOccurrence = ptr(t0)
	_, err := Apply(object(kmip.StateActive), ev, now)
	assert.ErrorIs(t, err, ErrInvalidRevocation)
}

func TestRevokeWithoutReasonIsInvalid(t *testing.T) {
	_, err := Apply(object(kmip.StateActive), Event{Kind: EventRevoke}, now)
	assert.ErrorIs(t, err, ErrInvalidRevocation)
}

// Review Focus 3: dates that have passed move the state when it is read, and the transition starts from there.
func TestEffectiveDateDriven(t *testing.T) {
	o := object(kmip.StatePreActive)
	assert.Equal(t, kmip.StatePreActive, Effective(o, now))

	o.Dates.Activation = ptr(now.Add(time.Hour))
	assert.Equal(t, kmip.StatePreActive, Effective(o, now))
	o.Dates.Activation = ptr(now.Add(-time.Hour))
	assert.Equal(t, kmip.StateActive, Effective(o, now))
	o.Dates.Deactivation = ptr(now)
	assert.Equal(t, kmip.StateDeactivated, Effective(o, now))

	active := object(kmip.StateActive)
	active.Dates.Deactivation = ptr(now.Add(-time.Minute))
	assert.Equal(t, kmip.StateDeactivated, Effective(active, now))
	got, err := Apply(active, destroy, now)
	require.NoError(t, err, "an Active object past its Deactivation Date is Deactivated, so it can be destroyed")
	assert.Equal(t, kmip.StateDestroyed, got.State)

	compromised := object(kmip.StateCompromised)
	compromised.Dates.Deactivation = ptr(now.Add(-time.Minute))
	assert.Equal(t, kmip.StateCompromised, Effective(compromised, now))
}
