package helpers

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsGeneratedKeyName(t *testing.T) {
	for _, name := range []string{"Key For CA CN=a", "Key For CA CN=a (imported)", "Key For Cert CN=b", "Key For CA CN="} {
		assert.True(t, IsGeneratedKeyName(name), name)
	}
	for _, name := range []string{"Key for ca CN=a", "X", "", " Key For CA CN=a", "My Key For CA CN=a"} {
		assert.False(t, IsGeneratedKeyName(name), name)
	}
}

func TestSuffixKeyName(t *testing.T) {
	assert.Equal(t, "n · 3f2a9c1e", SuffixKeyName("n", "3f2a9c1e-5b7d-4c1a-9e2f-0a1b2c3d4e5f"))
	assert.Equal(t, "Key For CA CN=X · 0d9e8f7a", SuffixKeyName("Key For CA CN=X", "0d9e8f7a-6b5c-4d3e-a2f1-e0d9c8b7a6f5"))
	assert.Equal(t, "n · abc", SuffixKeyName("n", "abc"), "a short id is used whole")
}
