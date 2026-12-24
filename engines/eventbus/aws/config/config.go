// Package config holds the settings of the aws_sqs_sns event bus engine.
package config

import (
	"fmt"
	"time"

	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	laws "github.com/lamassuiot/lamassuiot/v4/shared/aws"
)

// AWSEventBus is the aws_sqs_sns engine configuration. The SDK settings stay at the top level, so existing files keep
// working; EphemeralQueues is only used under subscriber_event_bus (the Device Manager SSE stream).
type AWSEventBus struct {
	laws.AWSSDKConfig `mapstructure:",squash"`
	EphemeralQueues   EphemeralQueues `mapstructure:"ephemeral_queues"`
}

// Defaults and limits of the ephemeral queue settings.
const (
	DefaultMessageRetention  = 15 * time.Minute
	DefaultHeartbeatInterval = 5 * time.Minute
	// DefaultHeartbeatTimeout matches the x-expires of the AMQP ephemeral queues.
	DefaultHeartbeatTimeout = time.Hour
	DefaultSweepInterval    = 15 * time.Minute

	// MinMessageRetention and MaxMessageRetention are the bounds SQS accepts for MessageRetentionPeriod.
	MinMessageRetention = time.Minute
	MaxMessageRetention = 14 * 24 * time.Hour

	// MaxHeartbeatTimeout bounds how long any queue, including one tagged with the timeout of an older config, is
	// protected after its last heartbeat. It also keeps the derived durations far from overflowing.
	MaxHeartbeatTimeout = 24 * time.Hour
	// MaxSweepInterval keeps MaxOrphanLifetime bounded.
	MaxSweepInterval = 24 * time.Hour

	// heartbeatTimeoutFactor keeps the default timeout at 3 intervals or more: one missed heartbeat plus clock skew.
	heartbeatTimeoutFactor = 3
)

// EphemeralQueues configures the per-process SQS queues of ephemeral subscriptions: each process tags its queue with a
// heartbeat, and the others delete the queues whose heartbeat stopped. A zero value selects the default.
type EphemeralQueues struct {
	// MessageRetention bounds the backlog of an orphan queue until it is deleted.
	MessageRetention time.Duration `mapstructure:"message_retention"`
	// HeartbeatInterval is how often a live process refreshes the heartbeat tag of its queue.
	HeartbeatInterval time.Duration `mapstructure:"heartbeat_interval"`
	// HeartbeatTimeout is the heartbeat age after which a queue is orphaned (default: max(1h, 3 × HeartbeatInterval),
	// capped at MaxHeartbeatTimeout).
	HeartbeatTimeout time.Duration `mapstructure:"heartbeat_timeout"`
	// SweepInterval is how often each process looks for orphaned queues, besides once at startup.
	SweepInterval time.Duration `mapstructure:"sweep_interval"`
}

// Effective returns the settings with defaults applied, or an error naming the first invalid setting.
func (c EphemeralQueues) Effective() (EphemeralQueues, error) {
	const prefix = "ephemeral_queues."
	for _, d := range []struct {
		key   string
		value time.Duration
	}{
		{"message_retention", c.MessageRetention},
		{"heartbeat_interval", c.HeartbeatInterval},
		{"heartbeat_timeout", c.HeartbeatTimeout},
		{"sweep_interval", c.SweepInterval},
	} {
		if err := cconfig.CheckDuration(prefix+d.key, d.value); err != nil {
			return EphemeralQueues{}, err
		}
	}

	// Checked before the default timeout is derived from it, which multiplies it.
	if maxInterval := MaxHeartbeatTimeout / 2; c.HeartbeatInterval > maxInterval {
		return EphemeralQueues{}, fmt.Errorf("%sheartbeat_interval must not exceed %s (half of the maximum heartbeat_timeout), got %s",
			prefix, maxInterval, c.HeartbeatInterval)
	}

	out := c
	if out.MessageRetention == 0 {
		out.MessageRetention = DefaultMessageRetention
	}
	if out.HeartbeatInterval == 0 {
		out.HeartbeatInterval = DefaultHeartbeatInterval
	}
	if out.HeartbeatTimeout == 0 {
		out.HeartbeatTimeout = min(max(DefaultHeartbeatTimeout, heartbeatTimeoutFactor*out.HeartbeatInterval), MaxHeartbeatTimeout)
	}
	if out.SweepInterval == 0 {
		out.SweepInterval = DefaultSweepInterval
	}

	if out.MessageRetention < MinMessageRetention || out.MessageRetention > MaxMessageRetention {
		return EphemeralQueues{}, fmt.Errorf("%smessage_retention must be between %s and %s (SQS limits), got %s",
			prefix, MinMessageRetention, MaxMessageRetention, out.MessageRetention)
	}
	if out.MessageRetention%time.Second != 0 {
		return EphemeralQueues{}, fmt.Errorf("%smessage_retention must be a whole number of seconds, got %s",
			prefix, out.MessageRetention)
	}
	if out.HeartbeatTimeout > MaxHeartbeatTimeout {
		return EphemeralQueues{}, fmt.Errorf("%sheartbeat_timeout must not exceed %s, got %s", prefix, MaxHeartbeatTimeout, out.HeartbeatTimeout)
	}
	if out.SweepInterval > MaxSweepInterval {
		return EphemeralQueues{}, fmt.Errorf("%ssweep_interval must not exceed %s, got %s", prefix, MaxSweepInterval, out.SweepInterval)
	}
	if out.HeartbeatTimeout < 2*out.HeartbeatInterval {
		return EphemeralQueues{}, fmt.Errorf("%sheartbeat_timeout (%s) must be at least twice %sheartbeat_interval (%s), so that one late heartbeat does not get a live queue deleted",
			prefix, out.HeartbeatTimeout, prefix, out.HeartbeatInterval)
	}

	return out, nil
}

// MaxOrphanLifetime is how long an orphaned queue can live: HeartbeatTimeout, then up to one sweep.
func (c EphemeralQueues) MaxOrphanLifetime() time.Duration {
	return c.HeartbeatTimeout + c.SweepInterval
}
