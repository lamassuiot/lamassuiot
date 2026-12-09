package cryptoengines

import (
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/stretchr/testify/assert"
)

func TestCapabilitiesSupports(t *testing.T) {
	caps := Capabilities{Items: []Capability{{Operation: kmip.OpSign, Algorithm: kmip.RSA, Lengths: []int{2048, 3072}}}}

	assert.True(t, caps.Supports(kmip.OpSign, kmip.RSA, 2048))
	assert.True(t, caps.Supports(kmip.OpSign, kmip.RSA, 3072))
	assert.False(t, caps.Supports(kmip.OpSign, kmip.RSA, 4096), "length not listed")
	assert.False(t, caps.Supports(kmip.OpSign, kmip.ECDSA, 256), "algorithm not listed")
	assert.False(t, caps.Supports(kmip.OpCreateKeyPair, kmip.RSA, 2048), "operation not listed")
	assert.False(t, Capabilities{}.Supports(kmip.OpSign, kmip.RSA, 2048), "no capabilities")
}

func TestSymmetricCapabilities(t *testing.T) {
	caps := SymmetricCapabilities([]int{128, 192, 256})
	for _, op := range []kmip.Operation{kmip.OpCreate, kmip.OpEncrypt, kmip.OpDecrypt, kmip.OpDestroy} {
		assert.True(t, caps.Supports(op, kmip.AES, 192), op.String())
	}
	assert.False(t, caps.Supports(kmip.OpEncrypt, kmip.AES, 64))
	assert.False(t, caps.Supports(kmip.OpCreateKeyPair, kmip.AES, 128))
	assert.Empty(t, SymmetricCapabilities(nil).Items)
}

type closingHandle struct{ closed bool }

func (h *closingHandle) Ref() KeyRef  { return KeyRef{} }
func (h *closingHandle) Close() error { h.closed = true; return nil }

type plainHandle struct{}

func (plainHandle) Ref() KeyRef { return KeyRef{} }

func TestCloseCallsCloser(t *testing.T) {
	h := &closingHandle{}
	Close(h)
	assert.True(t, h.closed)
	Close(plainHandle{}) // no Closer: nothing to do
	Close(nil)
}
