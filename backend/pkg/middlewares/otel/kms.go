package auditpub

import (
	"context"

	lservices "github.com/lamassuiot/lamassuiot/v4/backend/pkg/services"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/lamassuiot/lamassuiot/v4/sdk"
	"go.opentelemetry.io/otel"
	semconv "go.opentelemetry.io/otel/semconv/v1.17.0"
	"go.opentelemetry.io/otel/trace"
)

type KMSOTelTracer struct {
	next        services.KMSService
	tracerName  string
	serviceName string
}

func NewKMSOTelTracer() lservices.KMSMiddleware {
	return func(next services.KMSService) services.KMSService {
		return &KMSOTelTracer{
			next:        next,
			tracerName:  "kms-svc",
			serviceName: "KMS",
		}
	}
}

func (mw KMSOTelTracer) GetCryptoEngineProvider(ctx context.Context) ([]*models.CryptoEngineProvider, error) {
	ctx, span := otel.GetTracerProvider().Tracer(mw.tracerName).Start(ctx, sdk.GetCallerFunctionName(), trace.WithAttributes(semconv.ServiceName(mw.serviceName)))
	defer span.End()

	return mw.next.GetCryptoEngineProvider(ctx)
}

func (mw KMSOTelTracer) GetCryptoPolicy(ctx context.Context) (*models.CryptoPolicy, error) {
	ctx, span := otel.GetTracerProvider().Tracer(mw.tracerName).Start(ctx, sdk.GetCallerFunctionName(), trace.WithAttributes(semconv.ServiceName(mw.serviceName)))
	defer span.End()

	return mw.next.GetCryptoPolicy(ctx)
}

func (mw KMSOTelTracer) GetKeys(ctx context.Context, input services.GetKeysInput) (string, error) {
	ctx, span := otel.GetTracerProvider().Tracer(mw.tracerName).Start(ctx, sdk.GetCallerFunctionName(), trace.WithAttributes(semconv.ServiceName(mw.serviceName)))
	defer span.End()

	return mw.next.GetKeys(ctx, input)
}

func (mw KMSOTelTracer) GetKey(ctx context.Context, input services.GetKeyInput) (*models.Key, error) {
	ctx, span := otel.GetTracerProvider().Tracer(mw.tracerName).Start(ctx, sdk.GetCallerFunctionName(), trace.WithAttributes(semconv.ServiceName(mw.serviceName)))
	defer span.End()

	return mw.next.GetKey(ctx, input)
}

func (mw KMSOTelTracer) GetKeysByPublicKey(ctx context.Context, input services.GetKeysByPublicKeyInput) ([]*models.Key, error) {
	ctx, span := otel.GetTracerProvider().Tracer(mw.tracerName).Start(ctx, sdk.GetCallerFunctionName(), trace.WithAttributes(semconv.ServiceName(mw.serviceName)))
	defer span.End()

	return mw.next.GetKeysByPublicKey(ctx, input)
}

func (mw KMSOTelTracer) GetKeyStats(ctx context.Context, input services.GetKeyStatsInput) (*models.KeyStats, error) {
	ctx, span := otel.GetTracerProvider().Tracer(mw.tracerName).Start(ctx, sdk.GetCallerFunctionName(), trace.WithAttributes(semconv.ServiceName(mw.serviceName)))
	defer span.End()

	return mw.next.GetKeyStats(ctx, input)
}

func (mw KMSOTelTracer) CreateKey(ctx context.Context, input services.CreateKeyInput) (output *models.Key, err error) {
	ctx, span := otel.GetTracerProvider().Tracer(mw.tracerName).Start(ctx, sdk.GetCallerFunctionName(), trace.WithAttributes(semconv.ServiceName(mw.serviceName)))
	defer span.End()

	return mw.next.CreateKey(ctx, input)
}

func (mw KMSOTelTracer) UpdateKeyMetadata(ctx context.Context, input services.UpdateKeyMetadataInput) (output *models.Key, err error) {
	ctx, span := otel.GetTracerProvider().Tracer(mw.tracerName).Start(ctx, sdk.GetCallerFunctionName(), trace.WithAttributes(semconv.ServiceName(mw.serviceName)))
	defer span.End()

	return mw.next.UpdateKeyMetadata(ctx, input)
}

func (mw KMSOTelTracer) UpdateKeyAliases(ctx context.Context, input services.UpdateKeyAliasesInput) (output *models.Key, err error) {
	ctx, span := otel.GetTracerProvider().Tracer(mw.tracerName).Start(ctx, sdk.GetCallerFunctionName(), trace.WithAttributes(semconv.ServiceName(mw.serviceName)))
	defer span.End()

	return mw.next.UpdateKeyAliases(ctx, input)
}

func (mw KMSOTelTracer) UpdateKeyName(ctx context.Context, input services.UpdateKeyNameInput) (output *models.Key, err error) {
	ctx, span := otel.GetTracerProvider().Tracer(mw.tracerName).Start(ctx, sdk.GetCallerFunctionName(), trace.WithAttributes(semconv.ServiceName(mw.serviceName)))
	defer span.End()

	return mw.next.UpdateKeyName(ctx, input)
}

func (mw KMSOTelTracer) UpdateKeyTags(ctx context.Context, input services.UpdateKeyTagsInput) (output *models.Key, err error) {
	ctx, span := otel.GetTracerProvider().Tracer(mw.tracerName).Start(ctx, sdk.GetCallerFunctionName(), trace.WithAttributes(semconv.ServiceName(mw.serviceName)))
	defer span.End()

	return mw.next.UpdateKeyTags(ctx, input)
}

func (mw KMSOTelTracer) SignMessage(ctx context.Context, input services.SignMessageInput) (output *models.MessageSignature, err error) {
	ctx, span := otel.GetTracerProvider().Tracer(mw.tracerName).Start(ctx, sdk.GetCallerFunctionName(), trace.WithAttributes(semconv.ServiceName(mw.serviceName)))
	defer span.End()

	return mw.next.SignMessage(ctx, input)
}

// EncryptMessage and DecryptMessage spans carry no attribute with data.
func (mw KMSOTelTracer) EncryptMessage(ctx context.Context, input services.EncryptInput) (*models.EncryptOutput, error) {
	ctx, span := otel.GetTracerProvider().Tracer(mw.tracerName).Start(ctx, sdk.GetCallerFunctionName(), trace.WithAttributes(semconv.ServiceName(mw.serviceName)))
	defer span.End()

	return mw.next.EncryptMessage(ctx, input)
}

func (mw KMSOTelTracer) DecryptMessage(ctx context.Context, input services.DecryptInput) (*models.DecryptOutput, error) {
	ctx, span := otel.GetTracerProvider().Tracer(mw.tracerName).Start(ctx, sdk.GetCallerFunctionName(), trace.WithAttributes(semconv.ServiceName(mw.serviceName)))
	defer span.End()

	return mw.next.DecryptMessage(ctx, input)
}

func (mw KMSOTelTracer) VerifySignature(ctx context.Context, input services.VerifySignInput) (output *models.MessageValidation, err error) {
	ctx, span := otel.GetTracerProvider().Tracer(mw.tracerName).Start(ctx, sdk.GetCallerFunctionName(), trace.WithAttributes(semconv.ServiceName(mw.serviceName)))
	defer span.End()

	return mw.next.VerifySignature(ctx, input)
}

func (mw KMSOTelTracer) ImportKey(ctx context.Context, input services.ImportKeyInput) (output *models.Key, err error) {
	ctx, span := otel.GetTracerProvider().Tracer(mw.tracerName).Start(ctx, sdk.GetCallerFunctionName(), trace.WithAttributes(semconv.ServiceName(mw.serviceName)))
	defer span.End()

	return mw.next.ImportKey(ctx, input)
}

func (mw KMSOTelTracer) ActivateKey(ctx context.Context, input services.KeyActionInput) (output *models.Key, err error) {
	ctx, span := otel.GetTracerProvider().Tracer(mw.tracerName).Start(ctx, sdk.GetCallerFunctionName(), trace.WithAttributes(semconv.ServiceName(mw.serviceName)))
	defer span.End()

	return mw.next.ActivateKey(ctx, input)
}

func (mw KMSOTelTracer) RevokeKey(ctx context.Context, input services.RevokeKeyInput) (output *models.Key, err error) {
	ctx, span := otel.GetTracerProvider().Tracer(mw.tracerName).Start(ctx, sdk.GetCallerFunctionName(), trace.WithAttributes(semconv.ServiceName(mw.serviceName)))
	defer span.End()

	return mw.next.RevokeKey(ctx, input)
}

func (mw KMSOTelTracer) DestroyKey(ctx context.Context, input services.KeyActionInput) (output *models.Key, err error) {
	ctx, span := otel.GetTracerProvider().Tracer(mw.tracerName).Start(ctx, sdk.GetCallerFunctionName(), trace.WithAttributes(semconv.ServiceName(mw.serviceName)))
	defer span.End()

	return mw.next.DestroyKey(ctx, input)
}

func (mw KMSOTelTracer) CheckKey(ctx context.Context, input services.CheckKeyInput) (output *services.CheckKeyOutput, err error) {
	ctx, span := otel.GetTracerProvider().Tracer(mw.tracerName).Start(ctx, sdk.GetCallerFunctionName(), trace.WithAttributes(semconv.ServiceName(mw.serviceName)))
	defer span.End()

	return mw.next.CheckKey(ctx, input)
}

func (mw KMSOTelTracer) GetKeyAttributes(ctx context.Context, input services.GetKeyAttributesInput) (output *services.KeyAttributes, err error) {
	ctx, span := otel.GetTracerProvider().Tracer(mw.tracerName).Start(ctx, sdk.GetCallerFunctionName(), trace.WithAttributes(semconv.ServiceName(mw.serviceName)))
	defer span.End()

	return mw.next.GetKeyAttributes(ctx, input)
}

func (mw KMSOTelTracer) GetCryptoProfiles(ctx context.Context, input services.GetCryptoProfilesInput) (string, error) {
	ctx, span := otel.GetTracerProvider().Tracer(mw.tracerName).Start(ctx, sdk.GetCallerFunctionName(), trace.WithAttributes(semconv.ServiceName(mw.serviceName)))
	defer span.End()

	return mw.next.GetCryptoProfiles(ctx, input)
}

func (mw KMSOTelTracer) GetCryptoProfile(ctx context.Context, input services.GetCryptoProfileInput) (*models.CryptoProfile, error) {
	ctx, span := otel.GetTracerProvider().Tracer(mw.tracerName).Start(ctx, sdk.GetCallerFunctionName(), trace.WithAttributes(semconv.ServiceName(mw.serviceName)))
	defer span.End()

	return mw.next.GetCryptoProfile(ctx, input)
}

func (mw KMSOTelTracer) CreateCryptoProfile(ctx context.Context, input services.CreateCryptoProfileInput) (*models.CryptoProfile, error) {
	ctx, span := otel.GetTracerProvider().Tracer(mw.tracerName).Start(ctx, sdk.GetCallerFunctionName(), trace.WithAttributes(semconv.ServiceName(mw.serviceName)))
	defer span.End()

	return mw.next.CreateCryptoProfile(ctx, input)
}

func (mw KMSOTelTracer) UpdateCryptoProfile(ctx context.Context, input services.UpdateCryptoProfileInput) (*models.CryptoProfile, error) {
	ctx, span := otel.GetTracerProvider().Tracer(mw.tracerName).Start(ctx, sdk.GetCallerFunctionName(), trace.WithAttributes(semconv.ServiceName(mw.serviceName)))
	defer span.End()

	return mw.next.UpdateCryptoProfile(ctx, input)
}

func (mw KMSOTelTracer) DeleteCryptoProfile(ctx context.Context, input services.DeleteCryptoProfileInput) error {
	ctx, span := otel.GetTracerProvider().Tracer(mw.tracerName).Start(ctx, sdk.GetCallerFunctionName(), trace.WithAttributes(semconv.ServiceName(mw.serviceName)))
	defer span.End()

	return mw.next.DeleteCryptoProfile(ctx, input)
}
