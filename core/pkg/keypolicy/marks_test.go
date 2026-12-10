package keypolicy

import (
	"encoding/json"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const nsaRef = "https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/"

func TestMarks(t *testing.T) {
	m := Marks(nil, "RSA", 2048)
	assert.Equal(t, map[string]any{
		"since":    "v4",
		"date":     "2026-12-02",
		"reason":   "NSA advisory: transition to post-quantum cryptography",
		"ref":      nsaRef,
		"violates": "RSA below 3072",
	}, m[models.CryptoMarkDeprecatedKey])
	assert.Equal(t, map[string]any{"compliant": true}, m[models.CryptoMarkSystemCompliantKey])

	m = Marks(DefaultRestricted(), "ECDSA", 384)
	_, has := m[models.CryptoMarkDeprecatedKey]
	assert.False(t, has)
	assert.Equal(t, map[string]any{"compliant": true}, m[models.CryptoMarkSystemCompliantKey])

	m = Marks(DefaultRestricted(), "AES", 128)
	assert.Equal(t, map[string]any{"compliant": false, "violates": "AES below 256"}, m[models.CryptoMarkSystemCompliantKey])
}

func roundTrip(t *testing.T, m map[string]any) map[string]any {
	b, err := json.Marshal(m)
	require.NoError(t, err)
	var out map[string]any
	require.NoError(t, json.Unmarshal(b, &out))
	return out
}

func TestMarkPatches(t *testing.T) {
	desired := Marks(nil, "RSA", 2048)

	current := roundTrip(t, map[string]any{"other": 1, models.CryptoMarkDeprecatedKey: desired[models.CryptoMarkDeprecatedKey],
		models.CryptoMarkSystemCompliantKey: desired[models.CryptoMarkSystemCompliantKey]})
	assert.Empty(t, MarkPatches(current, desired))

	ops := MarkPatches(map[string]any{"other": 1}, desired)
	require.Len(t, ops, 2)
	paths := map[string]models.PatchOp{}
	for _, op := range ops {
		paths[op.Path] = op.Op
	}
	assert.Equal(t, models.PatchAdd, paths["/lamassu.io~1crypto~1deprecated"])
	assert.Equal(t, models.PatchAdd, paths["/lamassu.io~1crypto~1system-compliant"])

	compliant := Marks(DefaultRestricted(), "ECDSA", 384)
	ops = MarkPatches(current, compliant)
	require.Len(t, ops, 1)
	assert.Equal(t, models.PatchRemove, ops[0].Op)
	assert.Equal(t, "/lamassu.io~1crypto~1deprecated", ops[0].Path)

	assert.Len(t, MarkPatches(nil, desired), 2)
}
