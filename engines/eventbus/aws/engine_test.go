package aws

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ThreeDotsLabs/watermill"
	"github.com/ThreeDotsLabs/watermill/message"
	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	sqstypes "github.com/aws/aws-sdk-go-v2/service/sqs/types"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/eventbus"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	awsconfig "github.com/lamassuiot/lamassuiot/v4/engines/eventbus/aws/config"
	"github.com/lamassuiot/lamassuiot/v4/shared/aws"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func prepareEventBusForTest(t *testing.T) (func() error, message.Publisher, func(serviceID string) message.Subscriber) {
	cleanup, _, conf, err := aws.RunAWSEmulationLocalStackDocker(false)
	if err != nil {
		t.Fatalf("could not run RabbitMQ docker: %s", err)
	}

	lPub := helpers.SetupLogger(config.Info, "test", "test-pub")
	publisher, err := NewAwsSnsPub(*conf, lPub)
	if err != nil {
		cleanup()
		t.Fatalf("could not create publisher: %s", err)
	}

	subFunc := func(serviceID string) message.Subscriber {
		lSub := helpers.SetupLogger(config.Info, "service", serviceID)
		subscriber, err := NewAwsSqsSub(*conf, serviceID, lSub)
		if err != nil {
			cleanup()
			t.Fatalf("could not create subscriber: %s", err)
		}

		return subscriber
	}

	return cleanup, publisher, subFunc
}

func TestMultiServiceSubscribe(t *testing.T) {
	eventbus.TestMultiServiceSubscribe(t, eventbus.EventBusTestInput{
		SetupEventBus: func() (func() error, message.Publisher, func(serviceID string) message.Subscriber) {
			cleanup, publisher, subFunc := prepareEventBusForTest(t)
			return cleanup, publisher, subFunc
		},
	})
}

func TestMultiConsumers(t *testing.T) {
	eventbus.TestMultiConsumers(t, eventbus.EventBusTestInput{
		SetupEventBus: func() (func() error, message.Publisher, func(serviceID string) message.Subscriber) {
			cleanup, publisher, subFunc := prepareEventBusForTest(t)
			return cleanup, publisher, subFunc
		},
	})
}

func TestWildcardSubscribe(t *testing.T) {
	eventbus.TestWildcardSubscribe(t, eventbus.EventBusTestInput{
		SetupEventBus: func() (func() error, message.Publisher, func(serviceID string) message.Subscriber) {
			cleanup, publisher, subFunc := prepareEventBusForTest(t)
			return cleanup, publisher, subFunc
		},
	})
}

func TestErrorHandling(t *testing.T) {
	eventbus.TestErrorHandling(t, eventbus.EventBusTestInput{
		SetupEventBus: func() (func() error, message.Publisher, func(serviceID string) message.Subscriber) {
			cleanup, publisher, subFunc := prepareEventBusForTest(t)
			return cleanup, publisher, subFunc
		},
	})
}

func TestNewAWSEngineRejectsInvalidEphemeralQueueSettings(t *testing.T) {
	logger := helpers.SetupLogger(config.Info, "test", "engine")
	_, err := NewAWSEngine(map[string]any{
		"region":           "eu-west-1",
		"ephemeral_queues": map[string]any{"message_retention": 300},
	}, "device-manager-sse-"+watermill.NewUUID(), logger)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "ephemeral_queues.message_retention")
}

// The engine is built for any event bus block of any service, so its error names the setting relative to its own
// block and leaves the path of the block, which only the caller knows, to the caller.
func TestNewAWSEngineErrorNamesSettingNotServiceBlock(t *testing.T) {
	logger := helpers.SetupLogger(config.Info, "test", "engine")
	_, err := NewAWSEngine(map[string]any{
		"region":           "eu-west-1",
		"ephemeral_queues": map[string]any{"sweep_interval": -time.Minute},
	}, "device-manager", logger)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "ephemeral_queues.sweep_interval")
	assert.NotContains(t, err.Error(), "subscriber_event_bus")
}

// The block travels from the YAML file through viper into EventBusEngine.Config, a ",remain" map that keeps the raw
// values, and then through DecodeStruct. Durations arrive as strings and the block is nested one level down.
func TestEphemeralQueuesLoadedFromYAMLConfigFile(t *testing.T) {
	type serviceConfig struct {
		SubscriberEventBus config.EventBusEngine `mapstructure:"subscriber_event_bus"`
	}
	load := func(t *testing.T, ephemeralQueues string) config.EventBusEngine {
		t.Helper()
		path := filepath.Join(t.TempDir(), "config.yml")
		yaml := "subscriber_event_bus:\n  enabled: true\n  provider: aws_sqs_sns\n  region: eu-west-1\n" + ephemeralQueues
		require.NoError(t, os.WriteFile(path, []byte(yaml), 0o600))
		t.Setenv("LAMASSU_CONFIG_FILE", path)
		conf, err := config.LoadConfig[serviceConfig](nil)
		require.NoError(t, err)
		return conf.SubscriberEventBus
	}
	logger := helpers.SetupLogger(config.Info, "test", "engine")

	t.Run("durations and flags", func(t *testing.T) {
		bus := load(t, `  ephemeral_queues:
    message_retention: 2m
    heartbeat_interval: 5m
    heartbeat_timeout: 20m
    sweep_interval: 30s
    legacy_cleanup: true
    legacy_min_age: 48h
`)
		engine, err := NewAWSEngine(bus.Config, "device-manager-sse-"+watermill.NewUUID(), logger)
		require.NoError(t, err)

		assert.Equal(t, awsconfig.EphemeralQueues{
			MessageRetention:  2 * time.Minute,
			HeartbeatInterval: 5 * time.Minute,
			HeartbeatTimeout:  20 * time.Minute,
			SweepInterval:     30 * time.Second,
			LegacyCleanup:     true,
			LegacyMinAge:      48 * time.Hour,
		}, engine.(*AwsEngine).config.EphemeralQueues)
		assert.Equal(t, "eu-west-1", engine.(*AwsEngine).config.Region, "the SDK settings stay at the top level of the block")
	})

	t.Run("a partial block keeps the defaults of the rest", func(t *testing.T) {
		bus := load(t, "  ephemeral_queues:\n    heartbeat_interval: 5m\n")
		engine, err := NewAWSEngine(bus.Config, "device-manager", logger)
		require.NoError(t, err)

		got := engine.(*AwsEngine).config.EphemeralQueues
		assert.Equal(t, 5*time.Minute, got.HeartbeatInterval)
		assert.Equal(t, awsconfig.DefaultMessageRetention, got.MessageRetention)
		assert.Equal(t, awsconfig.DefaultHeartbeatTimeout, got.HeartbeatTimeout)
	})

	t.Run("a number without a unit is rejected", func(t *testing.T) {
		bus := load(t, "  ephemeral_queues:\n    sweep_interval: 30\n")
		_, err := NewAWSEngine(bus.Config, "device-manager", logger)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "ephemeral_queues.sweep_interval")
	})

	t.Run("no block at all", func(t *testing.T) {
		engine, err := NewAWSEngine(load(t, "").Config, "device-manager", logger)
		require.NoError(t, err)
		assert.Equal(t, awsconfig.DefaultSweepInterval, engine.(*AwsEngine).config.EphemeralQueues.SweepInterval)
	})
}

func TestNewAWSEngineAcceptsConfigWithoutEphemeralQueues(t *testing.T) {
	logger := helpers.SetupLogger(config.Info, "test", "engine")
	engine, err := NewAWSEngine(map[string]any{"region": "eu-west-1"}, "device-manager", logger)
	require.NoError(t, err)
	assert.Implements(t, (*eventbus.EphemeralSubscriberEngine)(nil), engine)
	assert.Equal(t, awsconfig.DefaultMessageRetention, engine.(*AwsEngine).config.EphemeralQueues.MessageRetention)
	assert.Equal(t, time.Hour, engine.(*AwsEngine).config.EphemeralQueues.HeartbeatTimeout, "the default must match the AMQP x-expires")
}

// TestEphemeralSubscriberRemovesOrphanQueues is the PLAT-07 regression test: the per-process SSE queues and SNS
// subscriptions of processes that went away were left behind for good.
func TestEphemeralSubscriberRemovesOrphanQueues(t *testing.T) {
	_, removeContainer, sdkConf, err := aws.RunAWSEmulationLocalStackDocker(false)
	require.NoError(t, err)
	defer removeContainer()

	ctx := context.Background()
	logger := helpers.SetupLogger(config.Info, "test", "ephemeral")
	engineConf, err := config.EncodeStruct(*sdkConf)
	require.NoError(t, err)
	engineConf["ephemeral_queues"] = map[string]any{
		"message_retention":  "60s",
		"heartbeat_interval": "1s",
		"heartbeat_timeout":  "3s",
		"sweep_interval":     "1s",
		"legacy_cleanup":     true,
		"legacy_min_age":     "3s",
	}
	newEphemeral := func(serviceID string) message.Subscriber {
		engine, err := NewAWSEngine(engineConf, serviceID, logger)
		require.NoError(t, err)
		sub, err := engine.(eventbus.EphemeralSubscriberEngine).EphemeralSubscriber()
		require.NoError(t, err)
		return sub
	}
	const topic = "device.#"

	// Two processes that stopped: their queues carry a heartbeat that is no longer refreshed.
	for range 2 {
		sub := newEphemeral("device-manager-sse-" + watermill.NewUUID())
		_, err := sub.Subscribe(ctx, topic)
		require.NoError(t, err)
		require.NoError(t, sub.Close())
	}
	// A process of an earlier version, which did not tag its queue.
	legacy, err := NewAwsSqsSub(*sdkConf, "device-manager-sse-"+watermill.NewUUID(), logger)
	require.NoError(t, err)
	_, err = legacy.Subscribe(ctx, topic)
	require.NoError(t, err)
	require.NoError(t, legacy.Close())
	// The durable queue of the Device Manager, shared by its replicas, is not ephemeral and must survive.
	durable, err := NewAwsSqsSub(*sdkConf, "device-manager", logger)
	require.NoError(t, err)
	_, err = durable.Subscribe(ctx, topic)
	require.NoError(t, err)
	require.NoError(t, durable.Close())

	awsConf, err := aws.GetAwsSdkConfig(*sdkConf)
	require.NoError(t, err)
	sqsClient := sqs.NewFromConfig(*awsConf)
	snsClient := sns.NewFromConfig(*awsConf)
	account, err := getAWSAccountID(*sdkConf)
	require.NoError(t, err)
	topicArn := fmt.Sprintf("arn:aws:sns:%s:%s:%s", sdkConf.Region, account, snsTopicName)

	sseQueues := func() []string {
		out, err := sqsClient.ListQueues(ctx, &sqs.ListQueuesInput{QueueNamePrefix: awssdk.String("device-manager-sse-")})
		require.NoError(t, err)
		return out.QueueUrls
	}
	subscribedQueues := func() []string {
		out, err := snsClient.ListSubscriptionsByTopic(ctx, &sns.ListSubscriptionsByTopicInput{TopicArn: awssdk.String(topicArn)})
		require.NoError(t, err)
		var names []string
		for _, s := range out.Subscriptions {
			endpoint := awssdk.ToString(s.Endpoint)
			names = append(names, endpoint[strings.LastIndex(endpoint, ":")+1:])
		}
		slices.Sort(names)
		return names
	}
	require.Len(t, sseQueues(), 3, "setup should leave three orphan SSE queues")
	require.Len(t, subscribedQueues(), 4)

	// Let the heartbeats age past heartbeat_timeout and the untagged queue past legacy_min_age.
	time.Sleep(4 * time.Second)

	ownID := "device-manager-sse-" + watermill.NewUUID()
	ownQueue := sqsQueueName(ownID, topic)
	live := newEphemeral(ownID)
	defer live.Close()
	msgs, err := live.Subscribe(ctx, topic)
	require.NoError(t, err)

	assert.Eventually(t, func() bool {
		queues := sseQueues()
		return len(queues) == 1 && strings.HasSuffix(queues[0], "/"+ownQueue)
	}, 20*time.Second, 500*time.Millisecond, "orphan SSE queues were not removed")
	assert.Eventually(t, func() bool {
		return slices.Equal(subscribedQueues(), []string{"device-manager-device-_", ownQueue})
	}, 20*time.Second, 500*time.Millisecond, "orphan SNS subscriptions were not removed: %v", subscribedQueues())

	ownURL, err := sqsClient.GetQueueUrl(ctx, &sqs.GetQueueUrlInput{QueueName: awssdk.String(ownQueue)})
	require.NoError(t, err)
	attrs, err := sqsClient.GetQueueAttributes(ctx, &sqs.GetQueueAttributesInput{
		QueueUrl:       ownURL.QueueUrl,
		AttributeNames: []sqstypes.QueueAttributeName{sqstypes.QueueAttributeNameMessageRetentionPeriod},
	})
	require.NoError(t, err)
	assert.Equal(t, "60", attrs.Attributes[string(sqstypes.QueueAttributeNameMessageRetentionPeriod)])
	tags, err := sqsClient.ListQueueTags(ctx, &sqs.ListQueueTagsInput{QueueUrl: ownURL.QueueUrl})
	require.NoError(t, err)
	assert.Contains(t, tags.Tags, heartbeatTagKey)
	assert.Equal(t, "3", tags.Tags[heartbeatTimeoutTagKey])

	// The live subscriber still receives events.
	pub, err := NewAwsSnsPub(*sdkConf, logger)
	require.NoError(t, err)
	defer pub.Close()
	require.NoError(t, pub.Publish("device.update", message.NewMessage(watermill.NewUUID(), []byte(`{"id":"dev-1"}`))))
	select {
	case msg := <-msgs:
		assert.JSONEq(t, `{"id":"dev-1"}`, string(msg.Payload))
		msg.Ack()
	case <-time.After(15 * time.Second):
		t.Fatal("the live ephemeral subscriber did not receive the event")
	}

	// Another process judged this one dead (it could not refresh its heartbeat for a while) and removed its
	// subscription and queue. The live subscriber must create both again and keep receiving.
	subs, err := snsClient.ListSubscriptionsByTopic(ctx, &sns.ListSubscriptionsByTopicInput{TopicArn: awssdk.String(topicArn)})
	require.NoError(t, err)
	for _, s := range subs.Subscriptions {
		if strings.HasSuffix(awssdk.ToString(s.Endpoint), ":"+ownQueue) {
			_, err := snsClient.Unsubscribe(ctx, &sns.UnsubscribeInput{SubscriptionArn: s.SubscriptionArn})
			require.NoError(t, err)
		}
	}
	_, err = sqsClient.DeleteQueue(ctx, &sqs.DeleteQueueInput{QueueUrl: ownURL.QueueUrl})
	require.NoError(t, err)

	assert.Eventually(t, func() bool {
		return slices.Contains(subscribedQueues(), ownQueue)
	}, 90*time.Second, 500*time.Millisecond, "the deleted queue and subscription were not created again")

	require.NoError(t, pub.Publish("device.update", message.NewMessage(watermill.NewUUID(), []byte(`{"id":"dev-2"}`))))
	select {
	case msg := <-msgs:
		assert.JSONEq(t, `{"id":"dev-2"}`, string(msg.Payload))
		msg.Ack()
	case <-time.After(30 * time.Second):
		t.Fatal("the subscriber did not resume receiving on the recreated queue")
	}

	// Another process's sweep removed this one's subscription and then failed to delete the queue. The queue still
	// exists, so tagging it keeps succeeding: the heartbeat must notice the missing subscription and restore it.
	subs, err = snsClient.ListSubscriptionsByTopic(ctx, &sns.ListSubscriptionsByTopicInput{TopicArn: awssdk.String(topicArn)})
	require.NoError(t, err)
	for _, s := range subs.Subscriptions {
		if strings.HasSuffix(awssdk.ToString(s.Endpoint), ":"+ownQueue) {
			_, err := snsClient.Unsubscribe(ctx, &sns.UnsubscribeInput{SubscriptionArn: s.SubscriptionArn})
			require.NoError(t, err)
		}
	}
	require.NotContains(t, subscribedQueues(), ownQueue)

	assert.Eventually(t, func() bool {
		return slices.Contains(subscribedQueues(), ownQueue)
	}, 30*time.Second, 500*time.Millisecond, "the subscription removed from a live queue was not restored")

	require.NoError(t, pub.Publish("device.update", message.NewMessage(watermill.NewUUID(), []byte(`{"id":"dev-3"}`))))
	select {
	case msg := <-msgs:
		assert.JSONEq(t, `{"id":"dev-3"}`, string(msg.Payload))
		msg.Ack()
	case <-time.After(30 * time.Second):
		t.Fatal("the subscriber did not receive events after its subscription was restored")
	}

	// Every heartbeat subscribes the queue again, which SNS treats as a no-op for an existing subscription with the
	// same attributes: after several heartbeats there is still one subscription per queue.
	time.Sleep(3 * time.Second)
	assert.Equal(t, []string{"device-manager-device-_", ownQueue}, subscribedQueues())
}
