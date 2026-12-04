package conformance

import (
	"context"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv"
)

// Target is the server under test: in-process dispatcher (CT), HTTPS endpoint (C8).
type Target interface {
	Send(ctx context.Context, request *ttlv.Node) (*ttlv.Node, error) // RequestMessage → ResponseMessage
	Capabilities() Capabilities
}

// TargetFactory builds a fresh target per vector, so one vector cannot see another's objects.
type TargetFactory func(t *testing.T) Target
