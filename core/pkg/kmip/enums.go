package kmip

import "fmt"

// ObjectType is the KMIP Object Type enumeration (§11.34).
type ObjectType uint32

const (
	SymmetricKey ObjectType = 0x02
	PublicKey    ObjectType = 0x03
	PrivateKey   ObjectType = 0x04
)

var objectTypeNames = map[ObjectType]string{
	SymmetricKey: "SymmetricKey",
	PublicKey:    "PublicKey",
	PrivateKey:   "PrivateKey",
}

// String returns the KMIP CamelCase name, or the hex value when it is not a known one.
func (v ObjectType) String() string { return name(objectTypeNames, v) }

// ParseObjectType parses a KMIP CamelCase name.
func ParseObjectType(s string) (ObjectType, error) { return parse(objectTypeNames, s, "object type") }

// CryptographicAlgorithm is the KMIP Cryptographic Algorithm enumeration (§11.12).
type CryptographicAlgorithm uint32

const (
	AES   CryptographicAlgorithm = 0x03
	RSA   CryptographicAlgorithm = 0x04
	ECDSA CryptographicAlgorithm = 0x06
	// EC is accepted in Create Key Pair as the name of an elliptic-curve key; the KMS stores it as ECDSA (C4 D13).
	EC CryptographicAlgorithm = 0x1A
)

var algorithmNames = map[CryptographicAlgorithm]string{
	AES:   "AES",
	RSA:   "RSA",
	ECDSA: "ECDSA",
	EC:    "EC",
}

// String returns the KMIP CamelCase name, or the hex value when it is not a known one.
func (v CryptographicAlgorithm) String() string { return name(algorithmNames, v) }

// ParseCryptographicAlgorithm parses a KMIP CamelCase name.
func ParseCryptographicAlgorithm(s string) (CryptographicAlgorithm, error) {
	return parse(algorithmNames, s, "cryptographic algorithm")
}

// Operation is the KMIP Operation enumeration (§11.36).
type Operation uint32

const (
	OpCreate           Operation = 0x01
	OpCreateKeyPair    Operation = 0x02
	OpRegister         Operation = 0x03
	OpCheck            Operation = 0x09
	OpGetAttributes    Operation = 0x0B
	OpGetAttributeList Operation = 0x0C
	OpActivate         Operation = 0x12
	OpRevoke           Operation = 0x13
	OpDestroy          Operation = 0x14
	OpEncrypt          Operation = 0x1F
	OpDecrypt          Operation = 0x20
	OpSign             Operation = 0x21
	OpSignatureVerify  Operation = 0x22
)

var operationNames = map[Operation]string{
	OpCreate:           "Create",
	OpCreateKeyPair:    "CreateKeyPair",
	OpRegister:         "Register",
	OpCheck:            "Check",
	OpGetAttributes:    "GetAttributes",
	OpGetAttributeList: "GetAttributeList",
	OpActivate:         "Activate",
	OpRevoke:           "Revoke",
	OpDestroy:          "Destroy",
	OpEncrypt:          "Encrypt",
	OpDecrypt:          "Decrypt",
	OpSign:             "Sign",
	OpSignatureVerify:  "SignatureVerify",
}

// String returns the KMIP CamelCase name, or the hex value when it is not a known one.
func (v Operation) String() string { return name(operationNames, v) }

// ParseOperation parses a KMIP CamelCase name.
func ParseOperation(s string) (Operation, error) { return parse(operationNames, s, "operation") }

func name[T ~uint32](names map[T]string, v T) string {
	if n, ok := names[v]; ok {
		return n
	}
	return fmt.Sprintf("0x%08x", uint32(v))
}

func parse[T ~uint32](names map[T]string, s, kind string) (T, error) {
	for v, n := range names {
		if n == s {
			return v, nil
		}
	}
	return 0, fmt.Errorf("unknown KMIP %s %q", kind, s)
}
