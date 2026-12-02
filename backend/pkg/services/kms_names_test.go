package services

import (
	"context"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Key names are unique (KMIP 2.1 §4.32). The names Lamassu generates for CAs and certificates get a suffix from the
// key's id, so they never collide; a name a person chose is refused when taken (C2, "Names").
func TestCreateKeyGeneratedNameGetsSuffix(t *testing.T) {
	svc, _ := newTestKMS(t, "e1", newSpyBackendEngine())
	ctx := context.Background()
	for range 2 {
		key, err := svc.CreateKey(ctx, services.CreateKeyInput{Algorithm: "ECDSA", Size: 256, Name: "Key For CA CN=X"})
		require.NoError(t, err)
		assert.Equal(t, chelpers.SuffixKeyName("Key For CA CN=X", key.ID), key.Name)
	}
}

func TestCreateKeyDuplicatePersonNameFails(t *testing.T) {
	engine := newSpyBackendEngine()
	svc, _ := newTestKMS(t, "e1", engine)
	ctx := context.Background()
	_, err := svc.CreateKey(ctx, services.CreateKeyInput{Algorithm: "ECDSA", Size: 256, Name: "payments"})
	require.NoError(t, err)
	_, err = svc.CreateKey(ctx, services.CreateKeyInput{Algorithm: "ECDSA", Size: 256, Name: "payments"})
	assert.ErrorIs(t, err, errs.ErrKeyNameExists)
}

func TestUpdateKeyNameDuplicateFails(t *testing.T) {
	svc, _ := newTestKMS(t, "e1", newSpyBackendEngine())
	ctx := context.Background()
	_, err := svc.CreateKey(ctx, services.CreateKeyInput{Algorithm: "ECDSA", Size: 256, Name: "a"})
	require.NoError(t, err)
	b, err := svc.CreateKey(ctx, services.CreateKeyInput{Algorithm: "ECDSA", Size: 256, Name: "b"})
	require.NoError(t, err)

	_, err = svc.UpdateKeyName(ctx, services.UpdateKeyNameInput{ID: b.ID, Name: "a"})
	assert.ErrorIs(t, err, errs.ErrKeyNameExists)

	renamed, err := svc.UpdateKeyName(ctx, services.UpdateKeyNameInput{ID: b.ID, Name: "b"})
	require.NoError(t, err, "a key keeps its own name")
	assert.Equal(t, "b", renamed.Name)
}
