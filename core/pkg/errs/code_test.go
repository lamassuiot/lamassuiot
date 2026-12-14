package errs

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCodeClassifiesErrors(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{nil, ""},
		{ErrValidateBadRequest, CodeValidation},
		{ErrCertificateStatusTransitionNotAllowed, CodeValidation}, // the controller answers 400
		{ErrDeviceInvalidStatus, CodeValidation},                   // the controller answers 422
		{ErrCANotFound, CodeNotFound},
		{ErrDeviceNotFound, CodeNotFound},
		{ErrCAAlreadyExists, CodeConflict},
		{ErrKeyInUse, CodeConflict},
		{ErrCascadeDeleteNotAllowed, CodeForbidden},
		// No controller maps these: the class follows their name.
		{ErrDMSAlreadyExists, CodeConflict},
		{ErrCryptoEngineNotFound, CodeNotFound},
		{ErrDMSInvalidAuthMode, CodeValidation},
		// EST rejections get their own classification in a later change.
		{ErrDMSEnrollInvalidCert, CodeInternal},
		{errors.New("x"), CodeInternal},
		{errors.New(""), CodeInternal},
		// Wrapped errors keep the class of what they wrap.
		{fmt.Errorf("ctx: %w", ErrCANotFound), CodeNotFound},
		{WrapError(errors.New("x"), &SentinelAPIError{Status: 409}), CodeConflict},
		{SentinelAPIError{Status: 401}, CodeUnauthorized},
		{SentinelAPIError{Status: 503}, CodeUnavailable},
		{SentinelAPIError{Status: 500}, CodeInternal},
	} {
		name := "nil"
		if tc.err != nil {
			name = tc.err.Error()
		}
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.want, Code(tc.err))
		})
	}
}
