package kmip_test

import (
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv"
	"github.com/stretchr/testify/assert"
)

// Every constant of the vocabulary has the value the KMIP 2.1 tables (generated from the Specification) give its name.
func TestValuesMatchSpecificationTables(t *testing.T) {
	enum := func(tag ttlv.Tag, name string, v uint32) {
		t.Helper()
		want, ok := ttlv.EnumByName(tag, name)
		if assert.True(t, ok, name) {
			assert.Equal(t, want, v, name)
		}
	}
	for _, s := range []kmip.State{kmip.StatePreActive, kmip.StateActive, kmip.StateDeactivated, kmip.StateCompromised,
		kmip.StateDestroyed, kmip.StateDestroyedCompromised} {
		enum(ttlv.TagState, s.String(), uint32(s))
	}
	for _, c := range []kmip.RevocationReasonCode{kmip.RevocationUnspecified, kmip.RevocationKeyCompromise,
		kmip.RevocationCACompromise, kmip.RevocationAffiliationChanged, kmip.RevocationSuperseded,
		kmip.RevocationCessationOfOperation, kmip.RevocationPrivilegeWithdrawn} {
		enum(ttlv.TagRevocationReasonCode, c.String(), uint32(c))
	}
	for _, op := range []kmip.Operation{kmip.OpCreate, kmip.OpCreateKeyPair, kmip.OpRegister, kmip.OpCheck,
		kmip.OpGetAttributes, kmip.OpGetAttributeList, kmip.OpActivate, kmip.OpRevoke, kmip.OpDestroy, kmip.OpSign,
		kmip.OpSignatureVerify} {
		enum(ttlv.TagOperation, op.String(), uint32(op))
	}
	for _, r := range []kmip.ResultReason{kmip.ReasonItemNotFound, kmip.ReasonInvalidMessage,
		kmip.ReasonOperationNotSupported, kmip.ReasonInvalidField, kmip.ReasonPermissionDenied,
		kmip.ReasonUsageLimitExceeded, kmip.ReasonIncompatibleCryptographicUsageMask, kmip.ReasonInvalidAttribute,
		kmip.ReasonObjectDestroyed, kmip.ReasonUnsupportedProtocolVersion, kmip.ReasonWrongKeyLifecycleState,
		kmip.ReasonGeneralFailure} {
		enum(ttlv.TagResultReason, r.String(), uint32(r))
	}
	for _, u := range []kmip.UsageLimitsUnit{kmip.UnitByte, kmip.UnitObject} {
		enum(ttlv.TagUsageLimitsUnit, u.String(), uint32(u))
	}
	for _, bit := range []kmip.UsageMask{kmip.UsageSign, kmip.UsageVerify, kmip.UsageEncrypt, kmip.UsageDecrypt,
		kmip.UsageCertificateSign, kmip.UsageCRLSign} {
		names := bit.Names()
		if assert.Len(t, names, 1) {
			want, ok := ttlv.MaskByNames(ttlv.TagCryptographicUsageMask, names)
			assert.True(t, ok)
			assert.Equal(t, want, uint32(bit), names[0])
		}
	}
}
