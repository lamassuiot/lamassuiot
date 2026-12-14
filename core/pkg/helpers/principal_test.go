package helpers

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAuthenticatedPrincipalSlotReturnsThePrincipalsAddedDownstream(t *testing.T) {
	ctx, authenticated := WithAuthenticatedPrincipalSlot(context.Background())
	assert.Empty(t, authenticated())

	AddAuthenticatedPrincipal(context.WithValue(ctx, struct{}{}, "derived"), "x509:boot-01/1a-2b")

	assert.Equal(t, []string{"x509:boot-01/1a-2b"}, authenticated())
}

// A request may be authenticated by several parties, such as a client
// certificate and the webhook that authorized it: all of them are kept.
func TestAuthenticatedPrincipalSlotKeepsEveryPrincipalAdded(t *testing.T) {
	ctx, authenticated := WithAuthenticatedPrincipalSlot(context.Background())

	AddAuthenticatedPrincipal(ctx, "x509:boot-01/1a-2b")
	AddAuthenticatedPrincipal(ctx, "webhook:corp-auth")

	assert.Equal(t, []string{"x509:boot-01/1a-2b", "webhook:corp-auth"}, authenticated())
}

func TestAuthenticatedPrincipalsReadsTheSlotOfAnEnclosingCall(t *testing.T) {
	assert.Empty(t, AuthenticatedPrincipals(context.Background()))

	ctx, _ := WithAuthenticatedPrincipalSlot(context.Background())
	AddAuthenticatedPrincipal(ctx, "x509:boot-01/1a-2b")

	assert.Equal(t, []string{"x509:boot-01/1a-2b"}, AuthenticatedPrincipals(context.WithValue(ctx, struct{}{}, "derived")))
}

func TestAddAuthenticatedPrincipalWithoutSlotIsANoop(t *testing.T) {
	assert.NotPanics(t, func() { AddAuthenticatedPrincipal(context.Background(), "anonymous") })
}
