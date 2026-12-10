// Package keypolicy evaluates the system crypto policy (a deny-list) and crypto profiles (allow-lists) against a key
// family and size, and computes the deprecation and compliance marks.
package keypolicy

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
)

// BaselineV4 names the deprecation baseline of Lamassu v4.
const BaselineV4 = "v4"

var families = map[string][]int{
	"RSA":   {1024, 2048, 3072, 4096, 8192},
	"ECDSA": {224, 256, 384, 521},
	"AES":   {128, 192, 256},
}

var v4Baseline = []models.AlgorithmRule{
	{Algorithm: "RSA", MinSize: 3072},
	{Algorithm: "ECDSA", MinSize: 384},
	{Algorithm: "AES", MinSize: 256},
}

// DefaultRestricted returns the factory system policy, which is the v4 baseline.
func DefaultRestricted() []models.AlgorithmRule {
	return cloneRules(v4Baseline)
}

func cloneRules(rules []models.AlgorithmRule) []models.AlgorithmRule {
	out := make([]models.AlgorithmRule, len(rules))
	for i, r := range rules {
		out[i] = models.AlgorithmRule{Algorithm: r.Algorithm, MinSize: r.MinSize, Sizes: slices.Clone(r.Sizes)}
	}
	return out
}

// Validate rejects unknown families, rules with both a threshold and a size list, and non-positive sizes.
func Validate(rules []models.AlgorithmRule) error {
	for i, r := range rules {
		if _, ok := families[r.Algorithm]; !ok {
			return fmt.Errorf("%w: rule %d: unknown algorithm %q (want RSA, ECDSA or AES)", errs.ErrInvalidCryptoRule, i, r.Algorithm)
		}
		if r.MinSize != 0 && len(r.Sizes) > 0 {
			return fmt.Errorf("%w: rule %d: min_size and sizes are mutually exclusive", errs.ErrInvalidCryptoRule, i)
		}
		if r.MinSize < 0 {
			return fmt.Errorf("%w: rule %d: min_size must be positive", errs.ErrInvalidCryptoRule, i)
		}
		for _, s := range r.Sizes {
			if s <= 0 {
				return fmt.Errorf("%w: rule %d: sizes must be positive", errs.ErrInvalidCryptoRule, i)
			}
		}
	}
	return nil
}

func sameFamily(r models.AlgorithmRule, alg string) bool {
	return strings.EqualFold(r.Algorithm, alg)
}

// Restricted returns the first deny rule that matches: a family-only rule denies the family, a sized rule denies sizes
// below min_size or in sizes.
func Restricted(rules []models.AlgorithmRule, alg string, size int) (models.AlgorithmRule, bool) {
	for _, r := range rules {
		if !sameFamily(r, alg) {
			continue
		}
		switch {
		case len(r.Sizes) > 0:
			if slices.Contains(r.Sizes, size) {
				return r, true
			}
		case r.MinSize > 0:
			if size < r.MinSize {
				return r, true
			}
		default:
			return r, true
		}
	}
	return models.AlgorithmRule{}, false
}

func allowedBy(r models.AlgorithmRule, alg string, size int) bool {
	if !sameFamily(r, alg) {
		return false
	}
	switch {
	case len(r.Sizes) > 0:
		return slices.Contains(r.Sizes, size)
	case r.MinSize > 0:
		return size >= r.MinSize
	default:
		return true
	}
}

// Allowed reports whether some allow rule matches; anything unlisted is refused.
func Allowed(rules []models.AlgorithmRule, alg string, size int) bool {
	for _, r := range rules {
		if allowedBy(r, alg, size) {
			return true
		}
	}
	return false
}

func joinSizes(sizes []int) string {
	parts := make([]string, len(sizes))
	for i, s := range sizes {
		parts[i] = strconv.Itoa(s)
	}
	return strings.Join(parts, ", ")
}

// DescribeDeny renders a deny rule: "RSA", "RSA below 3072", "RSA 1024, 2048".
func DescribeDeny(r models.AlgorithmRule) string {
	switch {
	case len(r.Sizes) > 0:
		return r.Algorithm + " " + joinSizes(r.Sizes)
	case r.MinSize > 0:
		return fmt.Sprintf("%s below %d", r.Algorithm, r.MinSize)
	default:
		return r.Algorithm
	}
}

// DescribeAllow renders an allow rule: "RSA", "RSA 3072 and above", "RSA 3072, 4096".
func DescribeAllow(r models.AlgorithmRule) string {
	switch {
	case len(r.Sizes) > 0:
		return r.Algorithm + " " + joinSizes(r.Sizes)
	case r.MinSize > 0:
		return fmt.Sprintf("%s %d and above", r.Algorithm, r.MinSize)
	default:
		return r.Algorithm
	}
}

// CheckSystem refuses a key spec the system policy restricts.
func CheckSystem(rules []models.AlgorithmRule, alg string, size int) error {
	if r, ok := Restricted(rules, alg, size); ok {
		return fmt.Errorf("%w: %s %d is restricted by the system crypto policy (%s)", errs.ErrCryptoPolicyViolation, alg, size, DescribeDeny(r))
	}
	return nil
}

// CheckProfile refuses a key spec the profile does not allow.
func CheckProfile(p models.CryptoProfile, alg string, size int) error {
	if !Allowed(p.AllowedAlgorithms, alg, size) {
		return fmt.Errorf("%w: %s %d is not allowed by crypto profile %s", errs.ErrCryptoPolicyViolation, alg, size, p.Name)
	}
	return nil
}

// Blocked returns the profile rules that allow at least one size the system policy restricts.
func Blocked(system []models.AlgorithmRule, profile []models.AlgorithmRule) []models.AlgorithmRule {
	var out []models.AlgorithmRule
	for _, pr := range profile {
		for _, size := range candidateSizes(pr.Algorithm, system, profile) {
			if !allowedBy(pr, pr.Algorithm, size) {
				continue
			}
			if _, ok := Restricted(system, pr.Algorithm, size); ok {
				out = append(out, pr)
				break
			}
		}
	}
	return out
}

func candidateSizes(alg string, lists ...[]models.AlgorithmRule) []int {
	var sizes []int
	for fam, s := range families {
		if strings.EqualFold(fam, alg) {
			sizes = append(sizes, s...)
		}
	}
	for _, list := range lists {
		for _, r := range list {
			if !sameFamily(r, alg) {
				continue
			}
			sizes = append(sizes, r.Sizes...)
			if r.MinSize > 0 {
				sizes = append(sizes, r.MinSize, r.MinSize-1)
			}
		}
	}
	slices.Sort(sizes)
	return slices.Compact(sizes)
}

// Hash is an order-independent fingerprint of a rule list (hex SHA-256).
func Hash(rules []models.AlgorithmRule) string {
	sorted := cloneRules(rules)
	for i := range sorted {
		slices.Sort(sorted[i].Sizes)
	}
	sort.Slice(sorted, func(i, j int) bool {
		a, b := sorted[i], sorted[j]
		if a.Algorithm != b.Algorithm {
			return a.Algorithm < b.Algorithm
		}
		if a.MinSize != b.MinSize {
			return a.MinSize < b.MinSize
		}
		return slices.Compare(a.Sizes, b.Sizes) < 0
	})
	b, _ := json.Marshal(sorted)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// PublicKeySpec returns the family and size of an RSA or ECDSA public key.
func PublicKeySpec(pub crypto.PublicKey) (alg string, size int, ok bool) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen(), true
	case *ecdsa.PublicKey:
		return "ECDSA", k.Curve.Params().BitSize, true
	}
	return "", 0, false
}
