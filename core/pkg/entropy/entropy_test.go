package entropy_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"math/big"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/entropy"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

type countingReader struct {
	n int
}

func (c *countingReader) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = 0xAB
	}
	c.n += len(b)
	return len(b), nil
}

func TestNewReadsFromDefaultSource(t *testing.T) {
	buf := make([]byte, 32)
	n, err := entropy.New(context.Background()).Read(buf)
	require.NoError(t, err)
	require.Equal(t, 32, n)
	require.NotEqual(t, make([]byte, 32), buf)
}

func TestSetSourceRedirectsEveryReader(t *testing.T) {
	// Create a reader before setting the source
	early := entropy.New(context.Background())

	src := &countingReader{}
	restore := entropy.SetSource(src)

	buf := make([]byte, 16)
	_, err := io.ReadFull(entropy.New(context.Background()), buf)
	require.NoError(t, err)
	require.Equal(t, bytes.Repeat([]byte{0xAB}, 16), buf)
	require.Equal(t, 16, src.n)

	// Check the previous reader was also redirected
	n, err := io.ReadFull(early, buf)
	require.Equal(t, bytes.Repeat([]byte{0xAB}, 16), buf)
	require.Equal(t, 16, n)

	// readers created before SetSource also follow the new source
	restore()
	_, err = io.ReadFull(early, buf)
	require.NoError(t, err)
	require.Equal(t, 32, src.n, "after restore the injected source must no longer be used")
}

func TestSetSourceNilRestoresCryptoRand(t *testing.T) {
	src := &countingReader{}
	entropy.SetSource(src)
	entropy.SetSource(nil)
	_, err := entropy.New(context.Background()).Read(make([]byte, 8))
	require.NoError(t, err)
	require.Zero(t, src.n)
}

func TestReaderWorksWithStdlibConsumers(t *testing.T) {
	r := entropy.New(context.Background())
	_, err := rand.Int(r, big.NewInt(1<<62))
	require.NoError(t, err)
}

func TestIntDrawsFromSourceAndStaysInRange(t *testing.T) {
	src := &countingReader{}
	defer entropy.SetSource(src)()

	limit := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 128), big.NewInt(1))
	a, err := entropy.Int(context.Background(), limit)
	require.NoError(t, err)
	b, err := entropy.Int(context.Background(), limit)
	require.NoError(t, err)
	require.Positive(t, src.n)
	require.Zero(t, a.Cmp(b), "constant source must give a constant value")
	require.Negative(t, a.Cmp(limit))
	require.GreaterOrEqual(t, a.Sign(), 0)
}

func scopeNames(t *testing.T, r io.Reader) []string {
	t.Helper()
	exp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp))
	prev := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	defer otel.SetTracerProvider(prev)

	_, err := r.Read(make([]byte, 4))
	require.NoError(t, err)

	var names []string
	for _, s := range exp.GetSpans() {
		names = append(names, s.InstrumentationScope.Name)
	}
	return names
}

func TestWithNameSetsTheTracerName(t *testing.T) {
	require.Equal(t, []string{"ca-svc"}, scopeNames(t, entropy.New(context.Background(), entropy.WithName("ca-svc"))))
}

func TestTracerNameDefaultsWhenUnset(t *testing.T) {
	require.Equal(t, []string{"entropy"}, scopeNames(t, entropy.New(context.Background())))
	require.Equal(t, []string{"entropy"}, scopeNames(t, entropy.New(context.Background(), entropy.WithName(""))))
}

func TestIntForwardsOptions(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	prev := otel.GetTracerProvider()
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp)))
	defer otel.SetTracerProvider(prev)

	_, err := entropy.Int(context.Background(), big.NewInt(10), entropy.WithName("serials"))
	require.NoError(t, err)
	require.NotEmpty(t, exp.GetSpans())
	require.Equal(t, "serials", exp.GetSpans()[0].InstrumentationScope.Name)
}
