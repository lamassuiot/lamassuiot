package assemblers

import (
	"io"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/config"
	"github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/require"
)

// crypto_engines.migrate_keys_format renamed keys to their digest; since C2 it is ignored with a warning.
func TestMigrateKeysFormatOnlyWarns(t *testing.T) {
	logger := logrus.New()
	logger.SetOutput(io.Discard)
	hook := logtest.NewLocal(logger)

	require.False(t, warnDeprecatedMigrateKeysFormat(logrus.NewEntry(logger), config.CryptoEngines{}))
	require.Empty(t, hook.AllEntries())

	require.True(t, warnDeprecatedMigrateKeysFormat(logrus.NewEntry(logger), config.CryptoEngines{MigrateKeysFormat: true}))
	require.Len(t, hook.AllEntries(), 1)
	require.Equal(t, logrus.WarnLevel, hook.LastEntry().Level)
	require.Contains(t, hook.LastEntry().Message, "migrate_keys_format is deprecated and ignored")
}
