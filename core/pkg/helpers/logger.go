package helpers

import (
	"context"
	"fmt"
	"io"
	"path"
	"runtime"

	formatter "github.com/antonfisher/nested-logrus-formatter"
	"github.com/lamassuiot/lamassuiot/v4/core"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/sirupsen/logrus"
	"go.opentelemetry.io/contrib/bridges/otellogrus"
	"go.opentelemetry.io/otel/log/global"
	"go.opentelemetry.io/otel/trace"
	"gopkg.in/yaml.v2"
)

var LogFormatter = &formatter.Formatter{
	TimestampFormat: "2006-01-02 15:04:05",
	HideKeys:        true,
	FieldsOrder:     []string{"src", "auth-mode", "auth-id", "trace-id", "span-id", "service", "subsystem", "subsystem-provider"},
	CallerFirst:     true,
	CustomCallerFormatter: func(f *runtime.Frame) string {
		filename := path.Base(f.File)
		return fmt.Sprintf(" [%s %s():%d]", filename, f.Function, f.Line)
	},
}

func SetupLogger(currentLevel config.LogLevel, serviceID string, subsystem string) *logrus.Entry {
	var err error
	logger := logrus.New()
	logger.SetFormatter(LogFormatter)
	lSubsystem := logger.WithFields(logrus.Fields{
		"service":   serviceID,
		"subsystem": subsystem,
	})

	if currentLevel == config.None {
		lSubsystem.Infof("subsystem logging will be disabled")
		lSubsystem.Logger.SetOutput(io.Discard)
	} else {
		// Add the hook to the local logger instance,
		// so entries written through lSubsystem are actually forwarded to OTEL.
		hook := otellogrus.NewHook(serviceID, otellogrus.WithLoggerProvider(global.GetLoggerProvider()))
		logger.AddHook(hook)

		level := logrus.GetLevel()

		if currentLevel != "" {
			level, err = logrus.ParseLevel(string(currentLevel))
			if err != nil {
				logrus.Warnf("'%s' invalid '%s' log level. Defaulting to global log level", subsystem, currentLevel)
			}
		} else {
			logrus.Warnf("'%s' log level not set. Defaulting to global log level", subsystem)
		}

		lSubsystem.Logger.SetLevel(level)
	}

	lSubsystem.Infof("log level set to '%s'", lSubsystem.Logger.GetLevel())
	return lSubsystem
}

// DebugTypedConfig logs a decoded config whose sensitive fields are masked by YAML.
// Callers must mask sensitive plain strings and must not pass raw config maps.
func DebugTypedConfig(logger *logrus.Entry, message string, cfg any) {
	if !logger.Logger.IsLevelEnabled(logrus.DebugLevel) {
		return
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		logger.Warnf("%s: could not encode configuration for logging (%T)", message, err)
		return
	}
	logger.Debugf("%s:\n%s", message, data)
}

func ConfigureLogger(ctx context.Context, logger *logrus.Entry) *logrus.Entry {
	logger = configureLoggerWitSourceAndCallerID(ctx, logger)
	logger = configureLoggerWithRequestID(ctx, logger)
	return logger
}

func configureLoggerWitSourceAndCallerID(ctx context.Context, logger *logrus.Entry) *logrus.Entry {
	source := ""
	authMode := ""
	authID := ""

	sourceCtx := ctx.Value(core.LamassuContextKeySource)
	if src, ok := sourceCtx.(string); ok {
		source = src
	}

	authIDCtx := ctx.Value(core.LamassuContextKeyAuthID)
	if id, ok := authIDCtx.(string); ok {
		authID = id
	}

	authModeCtx := ctx.Value(core.LamassuContextKeyAuthType)
	if mode, ok := authModeCtx.(string); ok {
		authMode = mode
	}

	logger = logger.WithField("src", source)
	logger = logger.WithField("auth-type", authMode)
	logger = logger.WithField("auth-id", authID)

	if authCtx := ctx.Value(core.LamassuContextKeyAuthContext); authCtx != nil {
		logger = logger.WithField("auth-context", authCtx)
	}

	return logger
}

func configureLoggerWithRequestID(ctx context.Context, logger *logrus.Entry) *logrus.Entry {
	spanCtx := trace.SpanFromContext(ctx).SpanContext()
	if spanCtx.HasTraceID() {
		return logger.WithField("trace-id", spanCtx.TraceID().String())
	}

	if spanCtx.HasSpanID() {
		return logger.WithField("span-id", spanCtx.SpanID().String())
	}

	return logger
}

func InitContext() context.Context {
	return context.Background()
}

func InitJobContext(jobName string) context.Context {
	ctx := context.Background()
	ctx = context.WithValue(ctx, core.LamassuContextKeyAuthType, "job")
	ctx = context.WithValue(ctx, core.LamassuContextKeyAuthID, jobName)
	return ctx
}

// InitSystemContext identifies an explicitly initiated system operation.
func InitSystemContext(operation string) context.Context {
	ctx := context.WithValue(context.Background(), core.LamassuContextKeyAuthType, "system")
	return context.WithValue(ctx, core.LamassuContextKeyAuthID, operation)
}
