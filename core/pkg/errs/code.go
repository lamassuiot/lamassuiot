package errs

import (
	"errors"
	"net/http"
)

// Codes classify why an operation failed, for audit records.
const (
	CodeValidation   = "validation"
	CodeNotFound     = "not_found"
	CodeConflict     = "conflict"
	CodeForbidden    = "forbidden"
	CodeUnauthorized = "unauthorized"
	CodeUnavailable  = "unavailable"
	CodeInternal     = "internal"
)

// codes follows the HTTP status each controller answers for the error, so an
// audit record agrees with the API. Errors no controller maps follow their
// name. EST rejections are left out on purpose: they are classified in a
// later change, and until then they are internal.
var codes = []struct {
	err  error
	code string
}{
	// Validation (400 and 422).
	{ErrValidateBadRequest, CodeValidation},
	{ErrCAType, CodeValidation},
	{ErrCANotCA, CodeValidation},
	{ErrCAStatus, CodeValidation},
	{ErrCAExpired, CodeValidation},
	{ErrCAOnHold, CodeValidation},
	{ErrCAAlreadyRevoked, CodeValidation},
	{ErrCAIssuanceExpiration, CodeValidation},
	{ErrCAIncompatibleValidity, CodeValidation},
	{ErrCAIncompatibleHashFunc, CodeValidation},
	{ErrCAValidCertAndPrivKey, CodeValidation},
	{ErrCertificateAlreadyRevoked, CodeValidation},
	{ErrCertificateStatusTransitionNotAllowed, CodeValidation},
	{ErrCertificateIssuerCAExists, CodeValidation},
	{ErrSignAsCANotAllowed, CodeValidation},
	{ErrInvalidKeySpec, CodeValidation},
	{ErrKeyEngineRequired, CodeValidation},
	{ErrKeyAliasCollidesWithKeyID, CodeValidation},
	{ErrKeyAliasReservedFormat, CodeValidation},
	{ErrEngineAlgNotSupported, CodeValidation},
	{ErrEngineHashAlgInconsistency, CodeValidation},
	{ErrDeviceInvalidStatus, CodeValidation},
	{ErrDeviceGroupCircularReference, CodeValidation},
	{ErrDMSInvalidAuthMode, CodeValidation},
	{ErrDMSOnlyEST, CodeValidation},
	{ErrDMSIssuanceProfile, CodeValidation},
	{ErrDMSIssuanceProfileOverridesCN, CodeValidation},

	// Not found (404).
	{ErrCANotFound, CodeNotFound},
	{ErrCertificateNotFound, CodeNotFound},
	{ErrIssuanceProfileNotFound, CodeNotFound},
	{ErrKeyNotFound, CodeNotFound},
	{ErrCryptoEngineNotFound, CodeNotFound},
	{ErrCRLNotFound, CodeNotFound},
	{ErrCRLSettingsNotFound, CodeNotFound},
	{ErrDMSNotFound, CodeNotFound},
	{ErrDeviceNotFound, CodeNotFound},
	{ErrDeviceGroupNotFound, CodeNotFound},
	{ErrSubscriptionNotFound, CodeNotFound},

	// Conflict (409).
	{ErrCAAlreadyExists, CodeConflict},
	{ErrCAFinalCRLPending, CodeConflict},
	{ErrCAKeyHeldByCRLSettings, CodeConflict},
	{ErrCertificateAlreadyExists, CodeConflict},
	{ErrCertificateInUse, CodeConflict},
	{ErrKeyAlreadyExists, CodeConflict},
	{ErrKeyInUse, CodeConflict},
	{ErrCRLSettingsNotActive, CodeConflict},
	{ErrCRLSettingsNotArchived, CodeConflict},
	{ErrCRLSettingsConflict, CodeConflict},
	{ErrDMSAlreadyExists, CodeConflict},
	{ErrDeviceAlreadyExists, CodeConflict},
	{ErrDeviceGroupAlreadyExists, CodeConflict},

	// Forbidden (403).
	{ErrCascadeDeleteNotAllowed, CodeForbidden},
}

// Code classifies err for an audit record: one of the Code* constants, or ""
// for a nil error. An error carrying an HTTP status (APIError) is classified
// by its status; a known error, also when wrapped, by the status its
// controller answers; anything else is internal.
func Code(err error) string {
	if err == nil {
		return ""
	}
	var apiErr APIError
	if errors.As(err, &apiErr) {
		status, _ := apiErr.APIError()
		return codeOfStatus(status)
	}
	for _, c := range codes {
		if errors.Is(err, c.err) {
			return c.code
		}
	}
	return CodeInternal
}

func codeOfStatus(status int) string {
	switch status {
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return CodeValidation
	case http.StatusUnauthorized:
		return CodeUnauthorized
	case http.StatusForbidden:
		return CodeForbidden
	case http.StatusNotFound:
		return CodeNotFound
	case http.StatusConflict:
		return CodeConflict
	case http.StatusServiceUnavailable:
		return CodeUnavailable
	}
	return CodeInternal
}
