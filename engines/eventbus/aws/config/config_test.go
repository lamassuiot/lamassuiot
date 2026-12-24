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

func TestEffectiveCapsDefaultTimeout(t *testing.T) {
	got, err := EphemeralQueues{HeartbeatInterval: 12 * time.Hour}.Effective()
	require.NoError(t, err)
	assert.Equal(t, MaxHeartbeatTimeout, got.HeartbeatTimeout, "3 × 12h would exceed the maximum; 2 × 12h still fits")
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
		{"interval too long for the maximum timeout", EphemeralQueues{HeartbeatInterval: 13 * time.Hour}, "ephemeral_queues.heartbeat_interval must not exceed 12h0m0s"},
		// About 148 years: 2 × and 3 × this interval overflow int64.
		{"interval that overflows", EphemeralQueues{HeartbeatInterval: 1300000 * time.Hour}, "ephemeral_queues.heartbeat_interval must not exceed 12h0m0s"},
		{"timeout above the maximum", EphemeralQueues{HeartbeatTimeout: 25 * time.Hour}, "ephemeral_queues.heartbeat_timeout must not exceed 24h0m0s"},
		{"sweep above the maximum", EphemeralQueues{SweepInterval: 25 * time.Hour}, "ephemeral_queues.sweep_interval must not exceed 24h0m0s"},
		{"timeout shorter than two beats", EphemeralQueues{HeartbeatInterval: time.Minute, HeartbeatTimeout: 90 * time.Second}, "at least twice ephemeral_queues.heartbeat_interval"},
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
