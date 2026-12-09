package conformance

import (
	"strings"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv"
)

// Phases a vector can be planned for.
var phases = []string{"C3", "C4", "C5", "C6", "C7", "C8"}

// opPhase is the phase that registers each operation's handler (high-level design, "Rollout per phase").
var opPhase = map[string]string{
	"Activate": "C3", "Revoke": "C3", "Destroy": "C3", "Check": "C3", "GetAttributes": "C3", "GetAttributeList": "C3",
	"Create": "C4", "CreateKeyPair": "C4", "Encrypt": "C4", "Decrypt": "C4", "Sign": "C4", "SignatureVerify": "C4",
	"Register": "C5", "Get": "C5", "Export": "C5",
	"AddAttribute": "C6", "ModifyAttribute": "C6", "DeleteAttribute": "C6", "SetAttribute": "C6", "AdjustAttribute": "C6",
	"Locate": "C6", "Query": "C6", "DiscoverVersions": "C6", "Ping": "C6", "Log": "C6",
}

// inScope lists, per kind, the values the programme implements (high-level design, Goals and Non-goals). A need of
// these kinds outside the list is out of scope; features, policies and transports are all out of scope.
var inScope = map[string][]string{
	"obj":  {"SymmetricKey", "PrivateKey", "PublicKey"},
	"alg":  {"AES", "RSA", "ECDSA", "EC"}, // EC approved 2026-11-30
	"mode": {"GCM", "CBC", "ECB"},
	"pad":  {"None", "PKCS5", "PSS", "PKCS1V1_5"},
	"fmt":  {"Raw", "TransparentSymmetricKey", "PKCS_1", "PKCS_8", "TransparentRSAPublicKey", "TransparentRSAPrivateKey", "X_509"},
	"attr": {"vendor", "Extractable"}, // C4: see attrPhase
}

// attrPhase is the phase that delivers what an attribute need asks for (C4 §10): vendor attributes come with the
// attribute operations, extractable keys with extractability.
var attrPhase = map[string]string{"vendor": "C6", "Extractable": "C5"}

// scopeWhy explains, per kind or code, why a need is out of scope; scope.yaml records it.
var scopeWhy = map[string]string{
	"obj":                  "Non-goals: object types other than SymmetricKey, PrivateKey and PublicKey",
	"alg":                  "Non-goals: algorithms other than AES, RSA, ECDSA and EC (ChaCha20, 3DES, HMAC, DSA…)",
	"mode":                 "Non-goals: block cipher modes other than GCM, CBC and ECB (AES-XTS…)",
	"pad":                  "Non-goals: padding methods other than None, PKCS5, PSS and PKCS#1 v1.5 (RSA-OAEP…)",
	"fmt":                  "Key formats outside the C5 codec (Raw, Transparent Symmetric, PKCS#1, PKCS#8, Transparent RSA, X.509)",
	"hash":                 "Decision 9: SHA-1 is rejected by the crypto policy",
	"op":                   "Non-goals: operation not planned in any phase",
	"feature:streaming":    "Non-goals: multi-part (streaming) cryptographic operations",
	"feature:async":        "Non-goals: asynchronous processing (the Asynchronous Indicator is answered synchronously)",
	"feature:login":        "Non-goals: Login, Logout, Delegated Login and Authentication in messages (identity is mTLS)",
	"feature:attestation":  "Not planned: attestation",
	"attr:QuantumSafe":     "C4 (QS-M-2): the Quantum Safe evaluation of a requested key (Protection Level, Protection Period, Quantum Safe) is out of reach; the Quantum Safe profile is far (high-level design)",
	"policy:gcm-client-iv": "Decision 3: GCM with a caller-supplied IV stays forbidden",
	"policy:sha1":          "Decision 9: SHA-1 in signatures is rejected by the crypto policy",
	"transport:ttlv":       "Non-goals: TTLV encoding",
}

// outOfScope reports whether a need is out of scope by design.
func outOfScope(code string) bool {
	kind, name, _ := strings.Cut(code, ":")
	switch kind {
	case "op":
		_, ok := opPhase[name]
		return !ok
	case "hash":
		return name == "SHA_1"
	case "feature", "policy", "transport":
		return true
	}
	for _, v := range inScope[kind] {
		if v == name {
			return false
		}
	}
	return true
}

func whyOutOfScope(code string) string {
	if why, ok := scopeWhy[code]; ok {
		return why
	}
	kind, _, _ := strings.Cut(code, ":")
	return scopeWhy[kind]
}

// PlannedPhase is the phase expected to make a vector pass: the latest phase among its operations and attribute needs,
// or C7 when it
// relies on message-layer features (several batch items, batch options, Maximum Response Size, protocol 2.0).
func PlannedPhase(n NeedSet, pairs []Pair) string {
	phase := ""
	for code := range n {
		if name, ok := strings.CutPrefix(code, "op:"); ok && opPhase[name] > phase {
			phase = opPhase[name]
		}
		if name, ok := strings.CutPrefix(code, "attr:"); ok && attrPhase[name] > phase {
			phase = attrPhase[name]
		}
	}
	if needsMessageLayer(pairs) && phase < "C7" {
		phase = "C7"
	}
	return phase
}

func needsMessageLayer(pairs []Pair) bool {
	for _, p := range pairs {
		h := p.Request.Child(ttlv.TagRequestHeader)
		if h.Child(ttlv.TagBatchOrderOption) != nil || h.Child(ttlv.TagBatchErrorContinuationOption) != nil ||
			h.Child(ttlv.TagMaximumResponseSize) != nil || len(p.Request.All(ttlv.TagBatchItem)) > 1 {
			return true
		}
		if minor := h.Child(ttlv.TagProtocolVersion).Child(ttlv.TagProtocolVersionMinor); minor != nil && minor.Value == int32(0) {
			return true
		}
	}
	return false
}
