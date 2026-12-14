package va

import (
	"context"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

// A job calls the assembled services with a context that carries no span. The
// span of the service's tracer must enclose its audit middleware, so the audit
// record of the job is summarized on the trace too.
func TestAssembledServicesRecordJobAuditsOnTheirSpan(t *testing.T) {
	_, err := StartVAServiceTestServer(t)
	require.NoError(t, err)

	recorder := tracetest.NewSpanRecorder()
	previous := otel.GetTracerProvider()
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder)))
	t.Cleanup(func() { otel.SetTracerProvider(previous) })

	for name, call := range map[string]func(context.Context) error{
		"CRL": func(ctx context.Context) error {
			return serverTest.VA.CRLService.DeleteCRLSettings(ctx, services.DeleteCRLSettingsInput{})
		},
		"CA": func(ctx context.Context) error {
			_, err := serverTest.CA.Service.UpdateCAStatus(ctx, services.UpdateCAStatusInput{})
			return err
		},
		"KMS": func(ctx context.Context) error {
			return serverTest.KMS.Service.DeleteKeyByID(ctx, services.GetKeyInput{})
		},
	} {
		t.Run(name, func(t *testing.T) {
			recorder.Reset()
			require.Error(t, call(helpers.InitJobContext("test-job")))

			audited := 0
			for _, span := range recorder.Ended() {
				for _, event := range span.Events() {
					if event.Name == "audit" {
						audited++
					}
				}
			}
			require.Equal(t, 1, audited, "the audit record of the job is not on any span")
		})
	}
}
