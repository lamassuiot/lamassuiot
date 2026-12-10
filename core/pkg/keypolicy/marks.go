package keypolicy

import (
	"encoding/json"
	"reflect"

	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
)

const (
	v4BaselineDate   = "2026-12-02"
	v4BaselineReason = "NSA advisory: transition to post-quantum cryptography"
	v4BaselineRef    = "https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/"
)

var markKeys = []string{models.CryptoMarkDeprecatedKey, models.CryptoMarkSystemCompliantKey}

// Marks returns the desired marks for a key spec: the deprecated mark when the v4 baseline restricts it, and the
// system-compliant mark against the given system policy.
func Marks(system []models.AlgorithmRule, alg string, size int) map[string]any {
	out := map[string]any{}
	if r, ok := Restricted(v4Baseline, alg, size); ok {
		out[models.CryptoMarkDeprecatedKey] = map[string]any{
			"since":    BaselineV4,
			"date":     v4BaselineDate,
			"reason":   v4BaselineReason,
			"ref":      v4BaselineRef,
			"violates": DescribeDeny(r),
		}
	}
	if r, ok := Restricted(system, alg, size); ok {
		out[models.CryptoMarkSystemCompliantKey] = map[string]any{"compliant": false, "violates": DescribeDeny(r)}
	} else {
		out[models.CryptoMarkSystemCompliantKey] = map[string]any{"compliant": true}
	}
	return out
}

// MarkPatches returns the JSON patches that turn the marks in current into desired. Other metadata keys are never
// touched; values are compared after JSON normalization.
func MarkPatches(current, desired map[string]any) []models.PatchOperation {
	pb := chelpers.NewPatchBuilder()
	for _, key := range markKeys {
		cur, hasCur := current[key]
		want, hasWant := desired[key]
		path := chelpers.JSONPointerBuilder(key)
		switch {
		case hasWant && (!hasCur || !jsonEqual(cur, want)):
			pb.Add(path, want)
		case !hasWant && hasCur:
			pb.Remove(path)
		}
	}
	return pb.Build()
}

func jsonEqual(a, b any) bool {
	var na, nb any
	ba, errA := json.Marshal(a)
	bb, errB := json.Marshal(b)
	if errA != nil || errB != nil {
		return false
	}
	if json.Unmarshal(ba, &na) != nil || json.Unmarshal(bb, &nb) != nil {
		return false
	}
	return reflect.DeepEqual(na, nb)
}
