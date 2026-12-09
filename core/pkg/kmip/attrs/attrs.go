// Package attrs holds the rules of the KMIP attributes the KMS supports (Specification 2.1 §4): who sets each one,
// whether a client may change it, whether it has several instances and for which object types. C3 uses them to name
// and order the attributes it returns; the attribute operations of C6 check writes against them.
package attrs

import "github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"

// SetBy says who may give an attribute its value.
type SetBy int

const (
	// SetByServer: only the server sets it.
	SetByServer SetBy = iota + 1
	// SetByServerOrClient: a client may supply it, at creation or later when ClientModifiable.
	SetByServerOrClient
)

// Rule is the rule of one attribute.
type Rule struct {
	Name             string // KMIP attribute name, equal to its tag name
	SetBy            SetBy
	ClientModifiable bool
	Multi            bool
	Types            []kmip.ObjectType
}

var (
	keys = []kmip.ObjectType{kmip.SymmetricKey, kmip.PublicKey, kmip.PrivateKey}
	pair = []kmip.ObjectType{kmip.PublicKey, kmip.PrivateKey}
)

func server(name string) Rule { return Rule{Name: name, SetBy: SetByServer, Types: keys} }

func client(name string, modifiable bool) Rule {
	return Rule{Name: name, SetBy: SetByServerOrClient, ClientModifiable: modifiable, Types: keys}
}

func multi(r Rule) Rule { r.Multi = true; return r }

// supported in the order Get Attribute List answers.
var supported = []Rule{
	server("UniqueIdentifier"),
	server("ObjectType"),
	client("CryptographicAlgorithm", false),
	client("CryptographicLength", false),
	client("CryptographicUsageMask", false),  // set by the server when the key is created
	client("CryptographicParameters", false), // the key's default for Encrypt and Decrypt (C4)
	server("State"),
	multi(client("Name", true)),
	multi(client("AlternativeName", true)),
	multi(client("ObjectGroup", true)),
	func() Rule { r := multi(client("Link", true)); r.Types = pair; return r }(),
	server("InitialDate"),
	client("ActivationDate", true),
	client("DeactivationDate", true),
	server("DestroyDate"),
	client("CompromiseOccurrenceDate", true),
	server("CompromiseDate"),
	server("LastChangeDate"),
	client("OriginalCreationDate", false),
	server("RevocationReason"),
	client("UsageLimits", false),
	client("Sensitive", true),
	server("AlwaysSensitive"),
	client("Extractable", true),
	server("NeverExtractable"),
}

var byName = func() map[string]Rule {
	m := make(map[string]Rule, len(supported))
	for _, r := range supported {
		m[r.Name] = r
	}
	return m
}()

// Lookup returns the rule of a supported attribute.
func Lookup(name string) (Rule, bool) {
	r, ok := byName[name]
	return r, ok
}

// Supported lists the supported attributes in the order Get Attribute List answers.
func Supported() []Rule {
	out := make([]Rule, len(supported))
	copy(out, supported)
	return out
}
