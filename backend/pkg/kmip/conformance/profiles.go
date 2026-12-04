package conformance

import (
	"strconv"
	"strings"
)

// ProfilesFor returns the server profiles a profile vector belongs to (Profiles 2.1 §6; Baseline's mandatory set
// includes the SKLC vectors, §6.2). Test Cases belong to no profile.
func ProfilesFor(id string) []string {
	prefixes := []struct {
		prefix   string
		profiles []string
	}{
		{"BL-", []string{"baseline-server"}},
		{"SKLC-", []string{"baseline-server", "symmetric-key-lifecycle-server"}},
		{"AKLC-", []string{"asymmetric-key-lifecycle-server"}},
		{"CS-BC-", []string{"basic-cryptographic-server"}},
		{"CS-AC-", []string{"advanced-cryptographic-server"}},
		{"CS-RNG-", []string{"rng-cryptographic-server"}},
		{"MSGENC-HTTPS-", []string{"https-server"}},
		{"MSGENC-JSON-", []string{"json-server"}},
		{"MSGENC-XML-", []string{"xml-server"}},
		{"TL-", []string{"tape-library-server"}},
		{"SASED-", []string{"storage-array-sed-server"}},
		{"OMOS-", []string{"opaque-managed-object-store-server"}},
		{"AX-", []string{"aes-xts-server"}},
		{"QS-", []string{"quantum-safe-server"}},
		{"PKCS11-", []string{"pkcs11-server"}},
	}
	for _, p := range prefixes {
		if strings.HasPrefix(id, p.prefix) {
			return p.profiles
		}
	}
	if strings.HasPrefix(id, "SKFF-") { // SKFF-M-1..4 basic, 5..8 intermediate, 9..12 advanced
		parts := strings.Split(id, "-")
		if len(parts) >= 3 {
			if n, err := strconv.Atoi(parts[2]); err == nil {
				switch {
				case n <= 4:
					return []string{"basic-symmetric-key-foundry-server"}
				case n <= 8:
					return []string{"intermediate-symmetric-key-foundry-server"}
				default:
					return []string{"advanced-symmetric-key-foundry-server"}
				}
			}
		}
	}
	return nil
}
