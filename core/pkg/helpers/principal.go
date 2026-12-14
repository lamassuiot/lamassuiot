package helpers

import "context"

type authenticatedPrincipalSlotKey struct{}

type authenticatedPrincipalSlot struct {
	principal string
}

// WithAuthenticatedPrincipalSlot lets a caller learn the principal that a
// downstream service authenticated itself (e.g. EST, which bypasses Authz).
// The returned function reports the principal set with SetAuthenticatedPrincipal.
func WithAuthenticatedPrincipalSlot(ctx context.Context) (context.Context, func() string) {
	slot := &authenticatedPrincipalSlot{}
	return context.WithValue(ctx, authenticatedPrincipalSlotKey{}, slot), func() string { return slot.principal }
}

// AuthenticatedPrincipal reports the principal set in the slot an enclosing
// call opened, without opening a new one. It is empty when there is none.
func AuthenticatedPrincipal(ctx context.Context) string {
	if slot, ok := ctx.Value(authenticatedPrincipalSlotKey{}).(*authenticatedPrincipalSlot); ok {
		return slot.principal
	}
	return ""
}

// SetAuthenticatedPrincipal records the principal authenticated by a service.
// It does nothing when no caller asked for it.
func SetAuthenticatedPrincipal(ctx context.Context, principal string) {
	if slot, ok := ctx.Value(authenticatedPrincipalSlotKey{}).(*authenticatedPrincipalSlot); ok {
		slot.principal = principal
	}
}
