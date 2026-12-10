package ops

import (
	"errors"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
)

// reasons maps the KMS errors to KMIP Result Reasons (Specification 2.1 §11.46), first match wins.
var reasons = []struct {
	err    error
	reason kmip.ResultReason
}{
	{errs.ErrKeyNotFound, kmip.ReasonItemNotFound},
	{errs.ErrValidateBadRequest, kmip.ReasonInvalidField},
	// The system crypto policy or a crypto profile refuses the key spec.
	{errs.ErrCryptoPolicyViolation, kmip.ReasonInvalidField},
	{errs.ErrKeyWrongState, kmip.ReasonWrongKeyLifecycleState},
	{errs.ErrKeyStateChanged, kmip.ReasonWrongKeyLifecycleState},
	{errs.ErrKeyDestroyed, kmip.ReasonObjectDestroyed},
	{errs.ErrKeyUsageNotAllowed, kmip.ReasonIncompatibleCryptographicUsageMask},
	{errs.ErrKeyUsageLimitExceeded, kmip.ReasonUsageLimitExceeded},
	// A CA still needs the key: server policy refuses the operation.
	{errs.ErrKeyInUse, kmip.ReasonPermissionDenied},
	{errs.ErrBadCryptographicParameters, kmip.ReasonBadCryptographicParameters},
	{errs.ErrFeatureNotSupported, kmip.ReasonFeatureNotSupported},
	{errs.ErrCryptographicFailure, kmip.ReasonCryptographicFailure},
}

// resultError turns a KMS error into a *kmip.ResultError with the error's text as message. An error the table does not
// know is returned as is: the dispatcher answers General Failure and hides its text.
func resultError(err error) error {
	if err == nil {
		return nil
	}
	for _, r := range reasons {
		if errors.Is(err, r.err) {
			return &kmip.ResultError{Reason: r.reason, Message: err.Error()}
		}
	}
	return err
}

func invalidField(message string) error {
	return &kmip.ResultError{Reason: kmip.ReasonInvalidField, Message: message}
}
