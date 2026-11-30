package conformance

import (
	"context"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/kmip/dispatch"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv"
)

type inProcess struct {
	d    *dispatch.Dispatcher
	caps Capabilities
}

// NewInProcess targets a dispatcher directly, without transport: test-only. Build the dispatcher with
// dispatch.WithAuthorizer(dispatch.AllowAll); without an authorizer it denies every item.
func NewInProcess(d *dispatch.Dispatcher, caps Capabilities) Target {
	return inProcess{d: d, caps: caps}
}

func (p inProcess) Send(ctx context.Context, req *ttlv.Node) (*ttlv.Node, error) {
	return p.d.Handle(ctx, req), nil
}

func (p inProcess) Capabilities() Capabilities {
	c := p.caps
	c.Operations = p.d.Operations()
	return c
}
