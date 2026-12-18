package config

import (
	"testing"
	"time"

	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDecodeKeepsSDKSettingsAndReadsEphemeralQueues(t *testing.T) {
	conf, err := cconfig.DecodeStruct[AWSEventBus](map[string]any{
		"region":       "eu-west-1",
		"endpoint_url": "http://localhost:4566",
		"ephemeral_queues": map[string]any{
			"message_retention":  "2m",
			"heartbeat_interval": "1m",
			"heartbeat_timeout":  "4m",
			"sweep_interval":     "10m",
			"legacy_cleanup":     true,
			"legacy_min_age":     "48h",
		},
	})
	require.NoError(t, err)

	assert.Equal(t, "eu-west-1", conf.Region)
	assert.Equal(t, "http://localhost:4566", conf.EndpointURL)
	assert.Equal(t, EphemeralQueues{
		MessageRetention:  2 * time.Minute,
		HeartbeatInterval: time.Minute,
		HeartbeatTimeout:  4 * time.Minute,
		SweepInterval:     10 * time.Minute,
		LegacyCleanup:     true,
		LegacyMinAge:      48 * time.Hour,
	}, conf.EphemeralQueues)
}

func TestEffectiveAppliesDefaults(t *testing.T) {
	got, err := EphemeralQueues{}.Effective()
	require.NoError(t, err)

	assert.Equal(t, EphemeralQueues{
		MessageRetention:  DefaultMessageRetention,
		HeartbeatInterval: DefaultHeartbeatInterval,
		HeartbeatTimeout:  DefaultHeartbeatTimeout,
		SweepInterval:     DefaultSweepInterval,
		LegacyCleanup:     false,
		LegacyMinAge:      DefaultLegacyMinAge,
	}, got)
}

func TestEffectiveDefaultTimeoutMatchesAMQPQueueExpiry(t *testing.T) {
	got, err := EphemeralQueues{}.Effective()
	require.NoError(t, err)
	assert.Equal(t, time.Hour, got.HeartbeatTimeout)
	assert.Equal(t, 15*time.Minute, got.MessageRetention)
}

func TestEffectiveKeepsDefaultTimeoutForShorterIntervals(t *testing.T) {
	got, err := EphemeralQueues{HeartbeatInterval: 2 * time.Minute}.Effective()
	require.NoError(t, err)
	assert.Equal(t, DefaultHeartbeatTimeout, got.HeartbeatTimeout)
}

func TestEffectiveRaisesDefaultTimeoutForLongIntervals(t *testing.T) {
	got, err := EphemeralQueues{HeartbeatInterval: 30 * time.Minute}.Effective()
	require.NoError(t, err)
	assert.Equal(t, 90*time.Minute, got.HeartbeatTimeout, "a fixed 1 h default would be shorter than two heartbeats")
}

func TestEffectiveRaisesDefaultLegacyMinAgeToTimeout(t *testing.T) {
	got, err := EphemeralQueues{HeartbeatInterval: 12 * time.Hour}.Effective()
	require.NoError(t, err)
	assert.Equal(t, 36*time.Hour, got.LegacyMinAge)
}

func TestEffectiveRejectsInvalidSettings(t *testing.T) {
	tests := []struct {
		name    string
		conf    EphemeralQueues
		wantErr string
	}{
		{"negative retention", EphemeralQueues{MessageRetention: -time.Second}, "ephemeral_queues.message_retention must not be negative"},
		{"unitless retention", EphemeralQueues{MessageRetention: 300}, "a number without a unit is read as nanoseconds"},
		{"retention below SQS minimum", EphemeralQueues{MessageRetention: 30 * time.Second}, "between 1m0s and 336h0m0s"},
		{"retention above SQS maximum", EphemeralQueues{MessageRetention: 15 * 24 * time.Hour}, "between 1m0s and 336h0m0s"},
		{"retention with fractional seconds", EphemeralQueues{MessageRetention: 90*time.Second + 500*time.Millisecond}, "whole number of seconds"},
		{"unitless interval", EphemeralQueues{HeartbeatInterval: 60}, "ephemeral_queues.heartbeat_interval"},
		{"negative sweep", EphemeralQueues{SweepInterval: -time.Minute}, "ephemeral_queues.sweep_interval must not be negative"},
		{"timeout shorter than two beats", EphemeralQueues{HeartbeatInterval: time.Minute, HeartbeatTimeout: 90 * time.Second}, "at least twice ephemeral_queues.heartbeat_interval"},
		{"legacy age shorter than timeout", EphemeralQueues{HeartbeatTimeout: time.Hour, LegacyMinAge: 30 * time.Minute}, "ephemeral_queues.legacy_min_age (30m0s) must not be shorter than ephemeral_queues.heartbeat_timeout (1h0m0s)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := tt.conf.Effective()
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

func TestEffectiveAcceptsSQSRetentionBounds(t *testing.T) {
	for _, d := range []time.Duration{MinMessageRetention, MaxMessageRetention} {
		got, err := EphemeralQueues{MessageRetention: d}.Effective()
		require.NoError(t, err)
		assert.Equal(t, d, got.MessageRetention)
	}
}

func TestMaxOrphanLifetime(t *testing.T) {
	got, err := EphemeralQueues{}.Effective()
	require.NoError(t, err)
	assert.Equal(t, DefaultHeartbeatTimeout+DefaultSweepInterval, got.MaxOrphanLifetime())
}
