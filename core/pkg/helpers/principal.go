package helpers

import (
	"context"
	"slices"
)

type authenticatedPrincipalSlotKey struct{}

type authenticatedPrincipalSlot struct {
	principals []string
}

// WithAuthenticatedPrincipalSlot lets a caller learn the principals that a
// downstream service authenticated itself (e.g. EST, which bypasses Authz).
// The returned function reports the principals added with AddAuthenticatedPrincipal.
func WithAuthenticatedPrincipalSlot(ctx context.Context) (context.Context, func() []string) {
	slot := &authenticatedPrincipalSlot{}
	return context.WithValue(ctx, authenticatedPrincipalSlotKey{}, slot), func() []string { return slices.Clone(slot.principals) }
}

// AuthenticatedPrincipals reports the principals added to the slot an
// enclosing call opened, without opening a new one. It is empty when there is none.
func AuthenticatedPrincipals(ctx context.Context) []string {
	if slot, ok := ctx.Value(authenticatedPrincipalSlotKey{}).(*authenticatedPrincipalSlot); ok {
		return slices.Clone(slot.principals)
	}
	return nil
}

// AddAuthenticatedPrincipal records a principal authenticated by a service. A
// request authenticated by several parties, such as a client certificate and a
// webhook, adds one principal for each. It does nothing when no caller asked for it.
func AddAuthenticatedPrincipal(ctx context.Context, principal string) {
	if slot, ok := ctx.Value(authenticatedPrincipalSlotKey{}).(*authenticatedPrincipalSlot); ok {
		slot.principals = append(slot.principals, principal)
	}
}
