package lifecycle

import (
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func publicObject(s kmip.State) Object {
	o := object(s)
	o.Type, o.Mask = kmip.PublicKey, kmip.UsageVerify
	return o
}

func TestAllowMatrix(t *testing.T) {
	signOK := map[kmip.State]error{
		kmip.StatePreActive: ErrWrongState, kmip.StateActive: nil, kmip.StateDeactivated: ErrWrongState,
		kmip.StateCompromised: ErrWrongState, kmip.StateDestroyed: ErrObjectDestroyed, kmip.StateDestroyedCompromised: ErrObjectDestroyed,
	}
	verifyOK := map[kmip.State]error{
		kmip.StatePreActive: ErrWrongState, kmip.StateActive: nil, kmip.StateDeactivated: nil,
		kmip.StateCompromised: ErrWrongState, kmip.StateDestroyed: ErrObjectDestroyed, kmip.StateDestroyedCompromised: ErrObjectDestroyed,
	}
	for _, s := range allStates {
		t.Run(s.String(), func(t *testing.T) {
			assertErr(t, signOK[s], Allow(object(s), kmip.OpSign, 0, now))
			assertErr(t, verifyOK[s], Allow(publicObject(s), kmip.OpSignatureVerify, 0, now))
			for _, op := range []kmip.Operation{kmip.OpGetAttributes, kmip.OpGetAttributeList, kmip.OpCheck} {
				assert.NoError(t, Allow(object(s), op, 0, now), op.String())
			}
		})
	}
}

func assertErr(t *testing.T, want, got error) {
	t.Helper()
	if want == nil {
		assert.NoError(t, got)
		return
	}
	assert.ErrorIs(t, got, want)
}

func TestAllowRequiresMask(t *testing.T) {
	assert.ErrorIs(t, Allow(publicObject(kmip.StateActive), kmip.OpSign, 0, now), ErrIncompatibleUsageMask)
	assert.ErrorIs(t, Allow(object(kmip.StateActive), kmip.OpSignatureVerify, 0, now), ErrIncompatibleUsageMask)
}

func TestAllowPurpose(t *testing.T) {
	o := object(kmip.StateActive)
	o.Mask = kmip.UsageCRLSign
	assert.NoError(t, Allow(o, kmip.OpSign, kmip.UsageCRLSign, now))
	assert.ErrorIs(t, Allow(o, kmip.OpSign, kmip.UsageCertificateSign, now), ErrIncompatibleUsageMask)
	assert.ErrorIs(t, Allow(o, kmip.OpSign, 0, now), ErrIncompatibleUsageMask, "the default purpose of Sign is Sign")
	full := object(kmip.StateActive)
	assert.ErrorIs(t, Allow(full, kmip.OpSign, kmip.UsageVerify, now), ErrIncompatibleUsageMask, "not a signing purpose")
	assert.ErrorIs(t, Allow(full, kmip.OpSign, kmip.UsageSign|kmip.UsageCRLSign, now), ErrIncompatibleUsageMask, "one purpose at a time")
}

func TestAllowUnknownOperationFailsClosed(t *testing.T) {
	assert.ErrorIs(t, Allow(object(kmip.StateActive), kmip.OpRegister, 0, now), ErrWrongState)
}

func TestNarrowOnlyIntersects(t *testing.T) {
	got, err := Narrow(object(kmip.StateActive), kmip.UsageCRLSign|kmip.UsageEncrypt, now)
	require.NoError(t, err)
	assert.Equal(t, kmip.UsageCRLSign, got.Mask)
	assert.Equal(t, kmip.StateActive, got.State)
	assert.Equal(t, now, *got.Dates.LastChange)
}

func TestNarrowToNothingFails(t *testing.T) {
	_, err := Narrow(object(kmip.StateActive), kmip.UsageEncrypt, now)
	assert.ErrorIs(t, err, ErrEmptyUsageMask)
	_, err = Narrow(object(kmip.StateDestroyed), kmip.UsageCRLSign, now)
	assert.ErrorIs(t, err, ErrObjectDestroyed)
}

func TestConsume(t *testing.T) {
	o := object(kmip.StateActive)
	got, err := Consume(o, 5)
	require.NoError(t, err)
	assert.Nil(t, got.Limits, "no limits: nothing to consume")

	o.Limits = &kmip.UsageLimits{Total: 10, Count: 3, Unit: kmip.UnitObject}
	got, err = Consume(o, 2)
	require.NoError(t, err)
	assert.EqualValues(t, 1, got.Limits.Count)
	assert.EqualValues(t, 3, o.Limits.Count, "the input is not changed")
	_, err = Consume(got, 2)
	assert.ErrorIs(t, err, ErrUsageLimitExceeded)
}

func TestCheck(t *testing.T) {
	assert.Equal(t, CheckResult{}, Check(object(kmip.StateActive), kmip.UsageSign, nil, now))
	assert.Equal(t, CheckResult{MaskDenied: true}, Check(object(kmip.StateDeactivated), kmip.UsageSign, nil, now))
	assert.Equal(t, CheckResult{MaskDenied: true}, Check(publicObject(kmip.StateActive), kmip.UsageSign, nil, now))
	assert.Equal(t, CheckResult{}, Check(publicObject(kmip.StateDeactivated), kmip.UsageVerify, nil, now))
	assert.Equal(t, CheckResult{MaskDenied: true}, Check(publicObject(kmip.StateCompromised), kmip.UsageVerify, nil, now))

	limited := object(kmip.StateActive)
	limited.Limits = &kmip.UsageLimits{Total: 10, Count: 2, Unit: kmip.UnitObject}
	three, two := int64(3), int64(2)
	assert.Equal(t, CheckResult{CountDenied: true}, Check(limited, 0, &three, now))
	assert.Equal(t, CheckResult{}, Check(limited, 0, &two, now))
	assert.Equal(t, CheckResult{}, Check(object(kmip.StateActive), 0, &three, now), "no limits: any count")
}
