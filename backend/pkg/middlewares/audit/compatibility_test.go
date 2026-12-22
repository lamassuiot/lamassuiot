package auditpub

import (
	"testing"

	coreaudit "github.com/lamassuiot/lamassuiot/v4/core/pkg/audit"
	"github.com/stretchr/testify/require"
)

func TestAuditPublisherInteroperatesWithCore(t *testing.T) {
	var publisher any = &AuditPublisher{}
	_, compatible := publisher.(*coreaudit.AuditPublisher)
	require.True(t, compatible, "backend and core publishers must be interchangeable")
}
