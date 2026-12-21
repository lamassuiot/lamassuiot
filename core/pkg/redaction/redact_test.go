package redaction_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/redaction"
	"github.com/stretchr/testify/require"
)

func TestRedactNestedAndCyclicValues(t *testing.T) {
	type inner struct {
		Token string `sensitive:"true"`
	}
	type outer struct {
		inner
		Visible string `sensitive:"false"`
	}
	item := outer{inner{"hidden-token"}, "visible"}
	var nilPtr *inner
	loop := map[string]any{"visible": &item, "empty": nilPtr}
	loop["cycle"] = loop
	for _, value := range []any{item, []outer{item}, [1]outer{item}, loop} {
		b, err := json.Marshal(redaction.Redact(value))
		require.NoError(t, err)
		require.NotContains(t, string(b), "hidden-token")
		require.Contains(t, string(b), "visible")
	}
	require.Equal(t, "hidden-token", item.Token)
}

func TestRedactPreservesTimestamp(t *testing.T) {
	timestamp := time.Unix(100, 0).UTC()
	require.Equal(t, timestamp, redaction.Redact(timestamp))
}

func TestRedactOpaqueMapsAndLargeValues(t *testing.T) {
	// Bare map keys are formatted as text, bypassing LogValue.
	for _, value := range []any{
		map[config.Password]string{"hidden-key": "value"},
		map[int]string{42: "hidden-value"},
		make([]string, 5000),
	} {
		require.Equal(t, redaction.Mask, redaction.Redact(value))
	}
}

func TestRedactPreservesPlainValues(t *testing.T) {
	type description struct {
		Name     string
		Optional *string
	}
	item := &description{Name: "visible"}
	require.Same(t, item, redaction.Redact(item))
	require.Nil(t, redaction.Redact(nil))
}
