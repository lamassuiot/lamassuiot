package kmip

import "encoding/json"

// Attribute is one instance of a KMIP attribute of a managed object (§4). Name is the attribute's name as its tag
// ("ActivationDate"); Index tells the instances of a multi-instance attribute apart. Value is a Go value: State,
// UsageMask, ObjectType, CryptographicAlgorithm, int32, bool, string, time.Time, Name, Link, RevocationReason or
// UsageLimits.
type Attribute struct {
	Name  string `json:"name"`
	Index int    `json:"index"`
	Value any    `json:"value"`
}

// MarshalJSON writes the value of an Object Type or Cryptographic Algorithm by its KMIP name, as the other enumerations
// already are. The types themselves get no MarshalText, which would change their JSON wherever else they are marshalled.
func (a Attribute) MarshalJSON() ([]byte, error) {
	value := a.Value
	switch v := a.Value.(type) {
	case ObjectType:
		value = v.String()
	case CryptographicAlgorithm:
		value = v.String()
	}
	type plain Attribute
	return json.Marshal(plain{Name: a.Name, Index: a.Index, Value: value})
}

// Name types (§11.31).
const (
	NameTypeUninterpretedTextString = "UninterpretedTextString"
	NameTypeURI                     = "URI"
)

// Name is the Name attribute (§4.32).
type Name struct {
	Value string `json:"value"`
	Type  string `json:"type"`
}

// Link types the KMS uses (§11.28).
const (
	LinkPublicKey  = "PublicKeyLink"
	LinkPrivateKey = "PrivateKeyLink"
)

// Link is the Link attribute (§4.31): the object is linked to LinkedObjectID by Type.
type Link struct {
	Type           string `json:"link_type"`
	LinkedObjectID string `json:"linked_object_id"`
}

// RevocationReason is the Revocation Reason attribute (§4.47).
type RevocationReason struct {
	Code    RevocationReasonCode `json:"code"`
	Message string               `json:"message,omitempty"`
}

// UsageLimits is the Usage Limits attribute (§4.59): Count of Total units of Unit remain.
type UsageLimits struct {
	Total int64           `json:"total"`
	Count int64           `json:"count"`
	Unit  UsageLimitsUnit `json:"unit"`
}
