package kmip

import (
	"encoding/json"
	"fmt"
)

// State is the KMIP State enumeration (§11.55): the lifecycle state of a managed object (§4.57).
type State uint32

const (
	StatePreActive            State = 0x01
	StateActive               State = 0x02
	StateDeactivated          State = 0x03
	StateCompromised          State = 0x04
	StateDestroyed            State = 0x05
	StateDestroyedCompromised State = 0x06
)

var stateNames = map[State]string{
	StatePreActive:            "PreActive",
	StateActive:               "Active",
	StateDeactivated:          "Deactivated",
	StateCompromised:          "Compromised",
	StateDestroyed:            "Destroyed",
	StateDestroyedCompromised: "DestroyedCompromised",
}

// String returns the KMIP CamelCase name, or the hex value when it is not a known one.
func (v State) String() string { return name(stateNames, v) }

// ParseState parses a KMIP CamelCase name.
func ParseState(s string) (State, error) { return parse(stateNames, s, "state") }

func (v State) MarshalText() ([]byte, error) { return marshalName(stateNames, v, "state") }

func (v *State) UnmarshalText(b []byte) error { return unmarshalName(stateNames, b, "state", v) }

// RevocationReasonCode is the KMIP Revocation Reason Code enumeration (§11.48).
type RevocationReasonCode uint32

const (
	RevocationUnspecified          RevocationReasonCode = 0x01
	RevocationKeyCompromise        RevocationReasonCode = 0x02
	RevocationCACompromise         RevocationReasonCode = 0x03
	RevocationAffiliationChanged   RevocationReasonCode = 0x04
	RevocationSuperseded           RevocationReasonCode = 0x05
	RevocationCessationOfOperation RevocationReasonCode = 0x06
	RevocationPrivilegeWithdrawn   RevocationReasonCode = 0x07
)

var revocationReasonNames = map[RevocationReasonCode]string{
	RevocationUnspecified:          "Unspecified",
	RevocationKeyCompromise:        "KeyCompromise",
	RevocationCACompromise:         "CACompromise",
	RevocationAffiliationChanged:   "AffiliationChanged",
	RevocationSuperseded:           "Superseded",
	RevocationCessationOfOperation: "CessationOfOperation",
	RevocationPrivilegeWithdrawn:   "PrivilegeWithdrawn",
}

// String returns the KMIP CamelCase name, or the hex value when it is not a known one.
func (v RevocationReasonCode) String() string { return name(revocationReasonNames, v) }

// ParseRevocationReasonCode parses a KMIP CamelCase name.
func ParseRevocationReasonCode(s string) (RevocationReasonCode, error) {
	return parse(revocationReasonNames, s, "revocation reason code")
}

// IsCompromise reports whether a Revoke with this reason puts the object in a compromised state (§6.1.44).
func (v RevocationReasonCode) IsCompromise() bool {
	return v == RevocationKeyCompromise || v == RevocationCACompromise
}

func (v RevocationReasonCode) MarshalText() ([]byte, error) {
	return marshalName(revocationReasonNames, v, "revocation reason code")
}

func (v *RevocationReasonCode) UnmarshalText(b []byte) error {
	return unmarshalName(revocationReasonNames, b, "revocation reason code", v)
}

// UsageLimitsUnit is the KMIP Usage Limits Unit enumeration (§11.60).
type UsageLimitsUnit uint32

const (
	UnitByte   UsageLimitsUnit = 0x01
	UnitObject UsageLimitsUnit = 0x02
)

var usageLimitsUnitNames = map[UsageLimitsUnit]string{UnitByte: "Byte", UnitObject: "Object"}

// String returns the KMIP CamelCase name, or the hex value when it is not a known one.
func (v UsageLimitsUnit) String() string { return name(usageLimitsUnitNames, v) }

func (v UsageLimitsUnit) MarshalText() ([]byte, error) {
	return marshalName(usageLimitsUnitNames, v, "usage limits unit")
}

func (v *UsageLimitsUnit) UnmarshalText(b []byte) error {
	return unmarshalName(usageLimitsUnitNames, b, "usage limits unit", v)
}

// UsageMask is the KMIP Cryptographic Usage Mask (§12.1, attribute §4.17). Only the bits the KMS uses are named here;
// the rest keep their value.
type UsageMask uint32

const (
	UsageSign            UsageMask = 0x1
	UsageVerify          UsageMask = 0x2
	UsageEncrypt         UsageMask = 0x4
	UsageDecrypt         UsageMask = 0x8
	UsageCertificateSign UsageMask = 0x1000
	UsageCRLSign         UsageMask = 0x2000
)

// usageBits in ascending bit order.
var usageBits = []struct {
	bit  UsageMask
	name string
}{
	{UsageSign, "Sign"}, {UsageVerify, "Verify"}, {UsageEncrypt, "Encrypt"}, {UsageDecrypt, "Decrypt"},
	{UsageCertificateSign, "CertificateSign"}, {UsageCRLSign, "CRLSign"},
}

// Has reports whether every bit of want is set.
func (m UsageMask) Has(want UsageMask) bool { return m&want == want }

// Names lists the names of the known bits set, in ascending bit order.
func (m UsageMask) Names() []string {
	names := []string{}
	for _, b := range usageBits {
		if m&b.bit != 0 {
			names = append(names, b.name)
		}
	}
	return names
}

// ParseUsageMask ORs the named bits.
func ParseUsageMask(names []string) (UsageMask, error) {
	var m UsageMask
	for _, n := range names {
		found := false
		for _, b := range usageBits {
			if b.name == n {
				m |= b.bit
				found = true
				break
			}
		}
		if !found {
			return 0, fmt.Errorf("unknown KMIP cryptographic usage %q", n)
		}
	}
	return m, nil
}

// MarshalJSON encodes the mask as the array of its bit names.
func (m UsageMask) MarshalJSON() ([]byte, error) { return json.Marshal(m.Names()) }

func (m *UsageMask) UnmarshalJSON(b []byte) error {
	var names []string
	if err := json.Unmarshal(b, &names); err != nil {
		return err
	}
	v, err := ParseUsageMask(names)
	if err != nil {
		return err
	}
	*m = v
	return nil
}

func marshalName[T ~uint32](names map[T]string, v T, kind string) ([]byte, error) {
	n, ok := names[v]
	if !ok {
		return nil, fmt.Errorf("unknown KMIP %s 0x%08x", kind, uint32(v))
	}
	return []byte(n), nil
}

func unmarshalName[T ~uint32](names map[T]string, b []byte, kind string, out *T) error {
	v, err := parse(names, string(b), kind)
	if err != nil {
		return err
	}
	*out = v
	return nil
}
