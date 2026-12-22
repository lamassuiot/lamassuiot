package sdk

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/url"
	"path"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"go.opentelemetry.io/contrib/instrumentation/host"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/log/global"
	"go.opentelemetry.io/otel/propagation"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

var (
	otelInitOnce     sync.Once
	otelShutdownFunc func(context.Context) error
	otelInitErr      error
)

// InitOtelSDK sets up the telemetry of the process once: later calls do nothing. info identifies the build of the
// service in the telemetry resource; its unknown fields are left out.
func InitOtelSDK(ctx context.Context, svcName string, config config.OTELConfig, info models.APIServiceInfo) (func(context.Context) error, error) {
	otelInitOnce.Do(func() {
		otelShutdownFunc, otelInitErr = initOtelSDKInternal(ctx, svcName, config, info)
	})
	return otelShutdownFunc, otelInitErr
}

func initOtelSDKInternal(ctx context.Context, svcName string, config config.OTELConfig, info models.APIServiceInfo) (func(context.Context) error, error) {
	var shutdownFuncs []func(context.Context) error
	var err error

	shutdown := func(ctx context.Context) error {
		var err error

		for _, fn := range shutdownFuncs {
			err = errors.Join(err, fn(ctx))
		}

		shutdownFuncs = nil

		return err
	}

	handleErr := func(inErr error) {
		err = errors.Join(inErr, shutdown(ctx))
	}

	resources, err := serviceResource(svcName, info)
	if err != nil {
		handleErr(err)
		log.Printf("Could not set resources: %s", err)
		return shutdown, err
	}

	err = setupTracerProvider(ctx, config.Traces, resources)
	if err != nil {
		log.Fatal(err)
		return nil, err
	}

	if config.Metrics.Enabled {
		err = setupMeterProvider(ctx, config.Metrics, resources)
		if err != nil {
			log.Fatal(err)
			return nil, err
		}
	}

	if config.Logging.Enabled {
		err = setupLogging(config.Logging, resources)
		if err != nil {
			log.Fatal(err)
			return nil, err
		}
	}

	// Set up the text map propagator to inject trace headers into HTTP requests
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	return shutdown, err
}

// serviceResource describes the service that emits the telemetry: its name and the build that produced it. Build
// details that are unknown, empty or "-" as in development builds, are left out.
func serviceResource(svcName string, info models.APIServiceInfo) (*resource.Resource, error) {
	attrs := []attribute.KeyValue{
		attribute.String("service.name", svcName),
		attribute.String("library.language", "go"),
	}
	for key, value := range map[string]string{
		"service.version":      info.Version,
		"lamassu.build.commit": info.BuildSHA,
		"lamassu.build.time":   info.BuildTime,
	} {
		if value != "" && value != "-" {
			attrs = append(attrs, attribute.String(key, value))
		}
	}
	return resource.New(context.Background(), resource.WithAttributes(attrs...))
}

func setupTracerProvider(ctx context.Context, config config.OTELTracesConfig, resources *resource.Resource) error {
	if !config.Enabled {
		// If tracing is disabled, use an SDK tracer provider with NeverSample so valid trace/span IDs are still
		// generated for log correlation, but no spans are sampled or exported.
		tp := sdktrace.NewTracerProvider(
			sdktrace.WithSampler(sdktrace.NeverSample()),
			sdktrace.WithResource(resources),
			sdktrace.WithSpanProcessor(authContextSpanProcessor{}),
		)
		otel.SetTracerProvider(tp)
		return nil
	}

	u := &url.URL{
		Scheme: config.Scheme,
		Host:   fmt.Sprintf("%s:%d", config.Hostname, config.Port),
	}
	if config.BasePath != "" {
		u.Path = path.Join("/", config.BasePath)
	}
	endpointURL := u.String()

	options := []otlptracehttp.Option{
		otlptracehttp.WithEndpointURL(endpointURL),
	}

	if config.Scheme == "http" {
		options = append(options, otlptracehttp.WithInsecure())
	}

	exporter, err := otlptrace.New(
		ctx,
		otlptracehttp.NewClient(
			options...,
		),
	)
	if err != nil {
		return err
	}

	tp := sdktrace.NewTracerProvider(
		sdktrace.WithSampler(sdktrace.AlwaysSample()),
		sdktrace.WithBatcher(diagnosticExporter{exporter}),
		sdktrace.WithResource(resources),
		sdktrace.WithSpanProcessor(authContextSpanProcessor{}),
	)

	// Register the global tracer provider
	otel.SetTracerProvider(tp)

	return nil
}

func setupMeterProvider(ctx context.Context, config config.OTELMetricsConfig, resources *resource.Resource) error {
	options := []otlpmetrichttp.Option{
		otlpmetrichttp.WithEndpoint(fmt.Sprintf("%s:%d", config.Hostname, config.Port)),
	}

	if config.Scheme == "http" {
		options = append(options, otlpmetrichttp.WithInsecure())
	}

	exporter, err := otlpmetrichttp.New(
		ctx,
		options...,
	)

	if err != nil {
		return err
	}

	interval, _ := time.ParseDuration(fmt.Sprintf("%dms", config.IntervalInMillis))

	// Register the exporter with an SDK via a periodic reader.
	mp := metric.NewMeterProvider(metric.WithReader(metric.NewPeriodicReader(exporter, metric.WithInterval(interval))), metric.WithResource(resources))

	err = host.Start(host.WithMeterProvider(mp))
	if err != nil {
		log.Fatal(err)
	}

	otel.SetMeterProvider(mp)

	return nil
}

func GetCallerFunctionName() string {
	pc, _, _, _ := runtime.Caller(1)

	fullName := fmt.Sprintf("%s", runtime.FuncForPC(pc).Name())
	split := strings.Split(fullName, ".")

	return split[len(split)-1]
}

func setupLogging(config config.OTELLoggingConfig, resources *resource.Resource) error {
	u := &url.URL{
		Scheme: config.Scheme,
		Host:   fmt.Sprintf("%s:%d", config.Hostname, config.Port),
	}
	if config.BasePath != "" {
		u.Path = path.Join("/", config.BasePath)
	}
	endpointURL := u.String()

	options := []otlploghttp.Option{
		otlploghttp.WithEndpointURL(endpointURL),
	}

	if config.Scheme == "http" {
		options = append(options, otlploghttp.WithInsecure())
	}

	exporter, err := otlploghttp.New(context.Background(), options...)
	if err != nil {
		return err
	}

	processor := sdklog.NewBatchProcessor(exporter)
	provider := sdklog.NewLoggerProvider(sdklog.WithProcessor(processor))

	global.SetLoggerProvider(provider)

	return nil
}
