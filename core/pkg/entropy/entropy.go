// Package entropy is the single place where Lamassu draws randomness from.
//
// Every cryptographic operation (key generation, signing, serial numbers, nonces, key wrapping)
// must read from a Reader returned by New instead of using crypto/rand directly, so the entropy
// source can be replaced in one place. The package only depends on OpenTelemetry, which lets any
// package (including core/pkg/helpers) import it without creating cycles.
package entropy

import (
	"context"
	"crypto/rand"
	"io"
	"math/big"
	"sync/atomic"

	"go.opentelemetry.io/otel"
	semconv "go.opentelemetry.io/otel/semconv/v1.17.0"
	"go.opentelemetry.io/otel/trace"
)

type source struct{ r io.Reader }

var current atomic.Pointer[source]

// SetSource replaces the process-wide entropy source and returns a function that restores the
// previous one. A nil reader selects crypto/rand. Readers obtained from New before the call also
// use the new source, since the source is resolved on every Read.
func SetSource(r io.Reader) (restore func()) {
	var next *source
	if r != nil {
		next = &source{r: r}
	}
	prev := current.Swap(next)
	return func() { current.Store(prev) }
}

func read(b []byte) (int, error) {
	if s := current.Load(); s != nil {
		return s.r.Read(b)
	}
	return rand.Read(b)
}

// defaultTracerName is used when the caller does not provide a name: an empty tracer name makes the
// OpenTelemetry SDK warn and fall back to its own default instrumentation name.
const defaultTracerName = "entropy"

type reader struct {
	ctx  context.Context
	name string
}

// Option customizes a reader returned by New.
type Option func(*reader)

// WithName sets the name of the OpenTelemetry tracer used for the spans recorded by the reader. An
// empty name keeps the default.
func WithName(name string) Option {
	return func(r *reader) {
		if name != "" {
			r.name = name
		}
	}
}

// New returns an io.Reader that yields random bytes from the configured entropy source, recording
// one trace span per Read under ctx. Without options the reader is fully transparent to the caller.
func New(ctx context.Context, opts ...Option) io.Reader {
	if ctx == nil {
		ctx = context.Background()
	}
	r := &reader{ctx: ctx, name: defaultTracerName}
	for _, opt := range opts {
		opt(r)
	}
	return r
}

func (r *reader) Read(b []byte) (int, error) {
	_, span := otel.GetTracerProvider().Tracer(r.name).Start(r.ctx, "Read", trace.WithAttributes(semconv.ServiceName("Entropy-Consumption")))
	defer span.End()

	return read(b)
}

// Int returns a uniform random value in [0, limit) read from the configured entropy source. It panics
// if limit <= 0, like crypto/rand.Int.
func Int(ctx context.Context, limit *big.Int, opts ...Option) (*big.Int, error) {
	return rand.Int(New(ctx, opts...), limit)
}
