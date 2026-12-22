package middleware

import (
	"context"
)

// NoAuthzPrincipal is the principal attributed to requests admitted by NoAuthzEngine.
const NoAuthzPrincipal = "system:authz-disabled"

// NoAuthzEngine disables authorization: guards built with it admit every request
// without reading credentials. It is selected in code only (integration tests and
// the monolithic without an authz service), never by a request or a config file.
type NoAuthzEngine struct{}

func (NoAuthzEngine) Authorize(context.Context, string, string, string, string, string, map[string]string) (bool, error) {
	return false, nil
}

func (NoAuthzEngine) GetFilter(context.Context, string, string, string, string) (string, error) {
	return "", nil
}

func (NoAuthzEngine) MatchAndAuthorize(context.Context, string, string, string, string, string, string, map[string]string) (bool, []string, error) {
	return false, nil, nil
}

func (NoAuthzEngine) MatchAndGetFilter(context.Context, string, string, string, string, string) (string, []string, error) {
	return "", nil, nil
}
