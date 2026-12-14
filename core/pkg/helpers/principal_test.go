package helpers

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAuthenticatedPrincipalSlotReturnsThePrincipalSetDownstream(t *testing.T) {
	ctx, authenticated := WithAuthenticatedPrincipalSlot(context.Background())
	assert.Equal(t, "", authenticated())

	SetAuthenticatedPrincipal(context.WithValue(ctx, struct{}{}, "derived"), "x509:boot-01/1a-2b")

	assert.Equal(t, "x509:boot-01/1a-2b", authenticated())
}

func TestAuthenticatedPrincipalReadsTheSlotOfAnEnclosingCall(t *testing.T) {
	assert.Equal(t, "", AuthenticatedPrincipal(context.Background()))

	ctx, _ := WithAuthenticatedPrincipalSlot(context.Background())
	SetAuthenticatedPrincipal(ctx, "x509:boot-01/1a-2b")

	assert.Equal(t, "x509:boot-01/1a-2b", AuthenticatedPrincipal(context.WithValue(ctx, struct{}{}, "derived")))
}

func TestSetAuthenticatedPrincipalWithoutSlotIsANoop(t *testing.T) {
	assert.NotPanics(t, func() { SetAuthenticatedPrincipal(context.Background(), "anonymous") })
}
