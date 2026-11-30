package kmip

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Values of KMIP 2.1 §11.47 (Result Status) and §11.46 (Result Reason).
func TestResultValues(t *testing.T) {
	assert.EqualValues(t, 0x00, StatusSuccess)
	assert.EqualValues(t, 0x01, StatusOperationFailed)
	assert.EqualValues(t, 0x02, StatusOperationPending)
	assert.EqualValues(t, 0x03, StatusOperationUndone)

	assert.EqualValues(t, 0x04, ReasonInvalidMessage)
	assert.EqualValues(t, 0x05, ReasonOperationNotSupported)
	assert.EqualValues(t, 0x0C, ReasonPermissionDenied)
	assert.EqualValues(t, 0x3F, ReasonUnsupportedProtocolVersion)
	assert.EqualValues(t, 0x100, ReasonGeneralFailure)

	assert.Equal(t, "OperationFailed", StatusOperationFailed.String())
	assert.Equal(t, "UnsupportedProtocolVersion", ReasonUnsupportedProtocolVersion.String())
	assert.Equal(t, "0x00000039", ResultReason(0x39).String())
}

func TestResultErrorMessage(t *testing.T) {
	err := &ResultError{Reason: ReasonPermissionDenied, Message: "no"}
	assert.Equal(t, "PermissionDenied: no", err.Error())

	var target *ResultError
	require.True(t, errors.As(fmt.Errorf("x: %w", err), &target))
	assert.Equal(t, ReasonPermissionDenied, target.Reason)
}
