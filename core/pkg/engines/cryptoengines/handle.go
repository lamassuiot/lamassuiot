package cryptoengines

import "io"

// KeyHandle answers "which key": one key loaded for one request. It does no cryptography itself; what the key
// can do is given by the capability interfaces it implements (Signer, SymmetricCipher). A handle that keeps key bytes
// also implements io.Closer, which zeroes them.
type KeyHandle interface {
	Ref() KeyRef
}

// Close releases what h holds, if it implements io.Closer. The KMS calls it on every handle it gets, once the request is
// done with it.
func Close(h KeyHandle) {
	if c, ok := h.(io.Closer); ok {
		_ = c.Close()
	}
}
