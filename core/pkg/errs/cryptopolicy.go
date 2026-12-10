package errs

import "errors"

var (
	ErrCryptoPolicyViolation   error = errors.New("crypto policy violation")
	ErrCryptoProfileNotFound   error = errors.New("crypto profile not found")
	ErrCryptoProfileNameExists error = errors.New("crypto profile name already exists")
	ErrCryptoProfileInUse      error = errors.New("crypto profile in use")
	ErrInvalidCryptoRule       error = errors.New("invalid crypto rule")
	ErrCryptoPolicyUnavailable error = errors.New("crypto policy unavailable")
)
