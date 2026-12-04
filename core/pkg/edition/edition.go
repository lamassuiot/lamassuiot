// Package edition explains why a provider is missing from a build. Some
// providers ship only in Lamassu Enterprise builds (go build -tags
// enterprise); without them their names are known but nothing is registered.
package edition

import (
	"errors"
	"fmt"
	"strings"
)

// ErrEnterpriseOnly reports a provider that this build does not include
// because it ships only in Lamassu Enterprise builds.
var ErrEnterpriseOnly = errors.New("only available in Lamassu Enterprise builds (build with -tags enterprise)")

var enterpriseProviders = map[string]struct{}{"oracle": {}}

// EnterpriseOnlyError returns an ErrEnterpriseOnly error naming the kind of
// provider when provider ships only in Lamassu Enterprise builds, and nil
// otherwise. Callers use it once the provider turned out not to be registered.
func EnterpriseOnlyError(kind, provider string) error {
	provider = strings.ToLower(strings.TrimSpace(provider))
	if _, ok := enterpriseProviders[provider]; !ok {
		return nil
	}
	return fmt.Errorf("%s provider %q is %w", kind, provider, ErrEnterpriseOnly)
}
