package kmip

// ResultStatus is the KMIP Result Status enumeration (§11.47).
type ResultStatus uint32

const (
	StatusSuccess          ResultStatus = 0x00
	StatusOperationFailed  ResultStatus = 0x01
	StatusOperationPending ResultStatus = 0x02
	StatusOperationUndone  ResultStatus = 0x03
)

var resultStatusNames = map[ResultStatus]string{
	StatusSuccess:          "Success",
	StatusOperationFailed:  "OperationFailed",
	StatusOperationPending: "OperationPending",
	StatusOperationUndone:  "OperationUndone",
}

// String returns the KMIP CamelCase name, or the hex value when it is not a known one.
func (v ResultStatus) String() string { return name(resultStatusNames, v) }

// ResultReason is the KMIP Result Reason enumeration (§11.46). Only the values the KMS answers are listed; each
// phase adds the ones it uses.
type ResultReason uint32

const (
	ReasonItemNotFound                       ResultReason = 0x01
	ReasonInvalidMessage                     ResultReason = 0x04
	ReasonOperationNotSupported              ResultReason = 0x05
	ReasonInvalidField                       ResultReason = 0x07
	ReasonFeatureNotSupported                ResultReason = 0x08
	ReasonCryptographicFailure               ResultReason = 0x0A
	ReasonPermissionDenied                   ResultReason = 0x0C
	ReasonUsageLimitExceeded                 ResultReason = 0x1A
	ReasonBadCryptographicParameters         ResultReason = 0x24
	ReasonIncompatibleCryptographicUsageMask ResultReason = 0x29
	ReasonInvalidAttribute                   ResultReason = 0x2C
	ReasonObjectDestroyed                    ResultReason = 0x36
	ReasonUnsupportedProtocolVersion         ResultReason = 0x3F
	ReasonWrongKeyLifecycleState             ResultReason = 0x43
	ReasonGeneralFailure                     ResultReason = 0x100
)

var resultReasonNames = map[ResultReason]string{
	ReasonItemNotFound:                       "ItemNotFound",
	ReasonInvalidMessage:                     "InvalidMessage",
	ReasonOperationNotSupported:              "OperationNotSupported",
	ReasonInvalidField:                       "InvalidField",
	ReasonFeatureNotSupported:                "FeatureNotSupported",
	ReasonCryptographicFailure:               "CryptographicFailure",
	ReasonPermissionDenied:                   "PermissionDenied",
	ReasonUsageLimitExceeded:                 "UsageLimitExceeded",
	ReasonBadCryptographicParameters:         "BadCryptographicParameters",
	ReasonIncompatibleCryptographicUsageMask: "IncompatibleCryptographicUsageMask",
	ReasonInvalidAttribute:                   "InvalidAttribute",
	ReasonObjectDestroyed:                    "ObjectDestroyed",
	ReasonUnsupportedProtocolVersion:         "UnsupportedProtocolVersion",
	ReasonWrongKeyLifecycleState:             "WrongKeyLifecycleState",
	ReasonGeneralFailure:                     "GeneralFailure",
}

// String returns the KMIP CamelCase name, or the hex value when it is not a known one.
func (v ResultReason) String() string { return name(resultReasonNames, v) }

// ResultError is a failed KMIP operation: it is answered as Operation Failed with its Result Reason and Message.
type ResultError struct {
	Reason  ResultReason
	Message string
}

func (e *ResultError) Error() string { return e.Reason.String() + ": " + e.Message }
