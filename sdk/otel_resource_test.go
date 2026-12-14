package sdk

import (
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
)

func resourceAttributes(t *testing.T, info models.APIServiceInfo) map[attribute.Key]string {
	t.Helper()
	res, err := serviceResource("CA Service", info)
	require.NoError(t, err)
	attrs := map[attribute.Key]string{}
	for _, kv := range res.Attributes() {
		attrs[kv.Key] = kv.Value.AsString()
	}
	return attrs
}

// The telemetry of a service identifies the build that produced it.
func TestServiceResourceIdentifiesTheBuild(t *testing.T) {
	attrs := resourceAttributes(t, models.APIServiceInfo{Version: "v4.1.0", BuildSHA: "73da19b5", BuildTime: "2026-12-14T09:53:29Z"})

	require.Equal(t, "CA Service", attrs["service.name"])
	require.Equal(t, "v4.1.0", attrs["service.version"])
	require.Equal(t, "73da19b5", attrs["lamassu.build.commit"])
	require.Equal(t, "2026-12-14T09:53:29Z", attrs["lamassu.build.time"])
}

// Unknown build details, empty or "-" as in development builds, are left out.
func TestServiceResourceOmitsUnknownBuildDetails(t *testing.T) {
	attrs := resourceAttributes(t, models.APIServiceInfo{Version: "-", BuildSHA: ""})

	require.Equal(t, "CA Service", attrs["service.name"])
	for _, key := range []attribute.Key{"service.version", "lamassu.build.commit", "lamassu.build.time"} {
		_, ok := attrs[key]
		require.False(t, ok, "unexpected %s", key)
	}
}
