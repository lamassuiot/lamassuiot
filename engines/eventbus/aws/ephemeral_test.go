package aws

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	wsqs "github.com/ThreeDotsLabs/watermill-aws/sqs"
	"github.com/ThreeDotsLabs/watermill/message"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	snstypes "github.com/aws/aws-sdk-go-v2/service/sns/types"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	sqstypes "github.com/aws/aws-sdk-go-v2/service/sqs/types"
	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	awsconfig "github.com/lamassuiot/lamassuiot/v4/engines/eventbus/aws/config"
	"github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The sweep finds a queue by the URL that ListQueues returns and by the ARN that a subscription names as its endpoint.
func TestQueueNameFromURLAndARN(t *testing.T) {
	const name = "device-manager-sse-" + ownUUID + "-device-_"
	assert.Equal(t, name, queueNameOfURL("https://sqs.eu-west-1.amazonaws.com/123456789012/"+name))
	assert.Equal(t, name, queueNameOfURL("http://sqs.eu-west-1.localhost.localstack.cloud:4566/000000000000/"+name))
	assert.Equal(t, name, queueNameOfARN("arn:aws:sqs:eu-west-1:123456789012:"+name))
}

// --- Heartbeat ---

// A queue must never exist without a heartbeat: a process that dies between creating it and its first beat would
// leave a queue that no sweep can age.
func TestEphemeralQueueIsCreatedWithItsHeartbeat(t *testing.T) {
	conf, err := awsconfig.EphemeralQueues{MessageRetention: 2 * time.Minute, HeartbeatTimeout: 20 * time.Minute}.Effective()
	require.NoError(t, err)
	generate := ephemeralCreateQueueInput(conf, func() time.Time { return testNow })

	input, err := generate(context.Background(), "device-manager-sse-"+ownUUID+"-device-_",
		wsqs.QueueConfigAttributes{MessageRetentionPeriod: "120"})

	require.NoError(t, err)
	assert.Equal(t, "device-manager-sse-"+ownUUID+"-device-_", aws.ToString(input.QueueName))
	assert.Equal(t, "120", input.Attributes[string(sqstypes.QueueAttributeNameMessageRetentionPeriod)])
	assert.Equal(t, map[string]string{
		heartbeatTagKey:        strconv.FormatInt(testNow.Unix(), 10),
		heartbeatTimeoutTagKey: "1200",
	}, input.Tags)
}

func TestEphemeralSubscribeTagsOwnQueueWithHeartbeat(t *testing.T) {
	fx := newEphemeralFixture()
	s := fx.subscriber(t, ownServiceID, awsconfig.EphemeralQueues{HeartbeatInterval: 2 * time.Minute, HeartbeatTimeout: 6 * time.Minute})

	_, err := s.subscribe(context.Background(), sseTopic)
	require.NoError(t, err)

	tags := fx.sqs.tags(sseQueue(ownUUID))
	assert.Equal(t, strconv.FormatInt(testNow.Unix(), 10), tags[heartbeatTagKey])
	assert.Equal(t, "360", tags[heartbeatTimeoutTagKey], "the queue declares its owner's timeout")
	assert.True(t, s.healthy())
}

func TestEphemeralHeartbeatRefreshesTag(t *testing.T) {
	fx := newEphemeralFixture()
	s := fx.subscriber(t, ownServiceID, awsconfig.EphemeralQueues{})
	_, err := s.subscribe(context.Background(), sseTopic)
	require.NoError(t, err)

	fx.now = testNow.Add(5 * time.Minute)
	s.beat(context.Background())

	assert.Equal(t, strconv.FormatInt(fx.now.Unix(), 10), fx.sqs.tags(sseQueue(ownUUID))[heartbeatTagKey])
}

func TestEphemeralHeartbeatRetriesAfterTransientFailure(t *testing.T) {
	fx := newEphemeralFixture()
	s := fx.subscriber(t, ownServiceID, awsconfig.EphemeralQueues{})
	fx.sqs.urlErrs = 1

	_, err := s.subscribe(context.Background(), sseTopic)
	require.NoError(t, err, "a transient error must not stop the service from starting")
	assert.NotContains(t, fx.sqs.tags(sseQueue(ownUUID)), heartbeatTagKey)
	assert.False(t, s.healthy())

	s.beat(context.Background())

	assert.Contains(t, fx.sqs.tags(sseQueue(ownUUID)), heartbeatTagKey, "the next heartbeat must tag the queue")
	assert.True(t, s.healthy())
}

// Another process saw this one's heartbeat stop (it could not reach SQS for a while) and removed its queue.
func TestEphemeralHeartbeatRecreatesOwnQueueDeletedByAnotherProcess(t *testing.T) {
	fx := newEphemeralFixture()
	s := fx.subscriber(t, ownServiceID, awsconfig.EphemeralQueues{})
	_, err := s.subscribe(context.Background(), sseTopic)
	require.NoError(t, err)
	own := sseQueue(ownUUID)
	fx.sns.remove(own)
	fx.sqs.remove(own)

	// SQS refuses a queue with the name of one deleted less than 60 s ago: the sweep stays paused meanwhile.
	s.beat(context.Background())
	assert.False(t, s.healthy())
	assert.False(t, fx.sqs.has(own))

	fx.now = testNow.Add(queueNameReuseDelay)
	s.beat(context.Background())

	assert.True(t, s.healthy())
	assert.Equal(t, strconv.FormatInt(fx.now.Unix(), 10), fx.sqs.tags(own)[heartbeatTagKey], "the queue was not created again")
	assert.Contains(t, fx.sns.endpoints(), queueARN(own), "the subscription was not created again")
}

// A process whose heartbeat went stale while it was alive (frozen, or cut off from SQS) can lose its subscription to a
// peer's sweep that then fails to delete the queue. The queue still exists, so tagging it succeeds.
func TestEphemeralHeartbeatRestoresSubscriptionRemovedByFailedSweep(t *testing.T) {
	fx := newEphemeralFixture()
	sweeper := fx.subscriber(t, ownServiceID, awsconfig.EphemeralQueues{})
	victim := fx.process(t, peerServiceID, awsconfig.EphemeralQueues{})
	ctx := context.Background()
	_, err := sweeper.subscribe(ctx, sseTopic)
	require.NoError(t, err)
	_, err = victim.subscribe(ctx, sseTopic)
	require.NoError(t, err)
	queue := sseQueue(peerUUID)

	// The victim stays silent for two hours, then the sweeper finds it stale, unsubscribes it and cannot delete it.
	fx.now = testNow.Add(2 * time.Hour)
	sweeper.beat(ctx)
	fx.sqs.deleteErr = errors.New("AccessDenied: sqs:DeleteQueue")
	sweeper.sweep(ctx)
	require.True(t, fx.sqs.has(queue), "the queue must survive the failed delete")
	require.NotContains(t, fx.sns.endpoints(), queueARN(queue), "the sweep must have removed the subscription")

	victim.beat(ctx)
	assert.Contains(t, fx.sns.endpoints(), queueARN(queue), "a live queue without a subscription never receives events again")

	// With its heartbeat fresh and its subscription back, the queue is left alone from now on.
	fx.sqs.deleteErr = nil
	sweeper.sweep(ctx)
	assert.True(t, fx.sqs.has(queue))
	assert.Contains(t, fx.sns.endpoints(), queueARN(queue))
}

// The sweep trusts a lookup that says a queue does not exist. If a queue that was just created is still invisible to
// it, the sweep removes the subscription of a live queue, which its owner's next heartbeat restores.
func TestEphemeralHeartbeatRestoresSubscriptionRemovedForQueueNotYetVisible(t *testing.T) {
	fx := newEphemeralFixture()
	sweeper := fx.subscriber(t, ownServiceID, awsconfig.EphemeralQueues{})
	newcomer := fx.process(t, peerServiceID, awsconfig.EphemeralQueues{})
	ctx := context.Background()
	_, err := sweeper.subscribe(ctx, sseTopic)
	require.NoError(t, err)
	_, err = newcomer.subscribe(ctx, sseTopic)
	require.NoError(t, err)
	queue := sseQueue(peerUUID)
	fx.sqs.invisible[queue] = 1

	sweeper.sweep(ctx)
	require.True(t, fx.sqs.has(queue))
	require.NotContains(t, fx.sns.endpoints(), queueARN(queue), "the sweep must have removed the subscription")

	newcomer.beat(ctx)

	assert.Contains(t, fx.sns.endpoints(), queueARN(queue))
}

// Only the heartbeat tag decides whether this process may judge others. Subscribing can fail because the topic is
// full, and the sweep is what frees a slot, so it must not wait for the subscription.
func TestEphemeralHeartbeatKeepsSweepEnabledWhileResubscriptionFails(t *testing.T) {
	fx := newEphemeralFixture()
	s := fx.subscriber(t, ownServiceID, awsconfig.EphemeralQueues{})
	_, err := s.subscribe(context.Background(), sseTopic)
	require.NoError(t, err)
	own := sseQueue(ownUUID)
	fx.sns.remove(own)
	fx.inner.initErr = &snstypes.FilterPolicyLimitExceededException{}

	s.beat(context.Background())

	assert.NotContains(t, fx.sns.endpoints(), queueARN(own))
	assert.True(t, s.healthy())

	fx.inner.initErr = nil
	s.beat(context.Background())
	assert.Contains(t, fx.sns.endpoints(), queueARN(own))
}

// A heartbeat that keeps failing for the same reason, such as a missing permission, is warned about once, not every
// interval for the life of the process; the "skipping orphan queue cleanup" warning of each sweep keeps reminding.
func TestEphemeralHeartbeatWarnsOncePerFailureStreak(t *testing.T) {
	fx := newEphemeralFixture()
	s := fx.subscriber(t, ownServiceID, awsconfig.EphemeralQueues{})
	logs := capture(s)
	ctx := context.Background()
	fx.sqs.tagErr = errors.New("AccessDenied: sqs:TagQueue")

	_, err := s.subscribe(ctx, sseTopic)
	require.NoError(t, err)
	s.beat(ctx)
	s.beat(ctx)

	const msg = "could not refresh the heartbeat"
	assert.Len(t, messagesAt(logs, logrus.WarnLevel, msg), 1, "only the first failure of a streak warns")
	assert.Len(t, messagesAt(logs, logrus.DebugLevel, msg), 2, "the repeats stay visible at debug level")

	fx.sqs.tagErr = nil
	s.beat(ctx)
	assert.Len(t, messagesAt(logs, logrus.InfoLevel, "recovered"), 1)

	fx.sqs.tagErr = errors.New("AccessDenied: sqs:TagQueue")
	s.beat(ctx)
	assert.Len(t, messagesAt(logs, logrus.WarnLevel, msg), 2, "a new streak warns again")
}

func TestEphemeralSweepIsReadOnlyWhileOwnHeartbeatFails(t *testing.T) {
	fx := newEphemeralFixture()
	fx.sqs.tagErr = errors.New("AccessDenied: sqs:TagQueue")
	s := fx.subscriber(t, ownServiceID, awsconfig.EphemeralQueues{})

	// A missing permission must not stop the service from starting.
	_, err := s.subscribe(context.Background(), sseTopic)
	require.NoError(t, err)
	assert.False(t, s.healthy())

	dead := fx.orphan(deadUUID, testNow.Add(-30*24*time.Hour), ago(2*time.Hour))
	s.sweep(context.Background())
	assert.True(t, fx.sqs.has(dead), "a process that cannot refresh its own heartbeat must not judge others by theirs")

	// Once the heartbeat recovers, the sweep resumes.
	fx.sqs.tagErr = nil
	s.beat(context.Background())
	s.sweep(context.Background())
	assert.False(t, fx.sqs.has(dead))
}

// --- Subscribe ---

func TestEphemeralSubscribeFailureDeletesItsQueue(t *testing.T) {
	fx := newEphemeralFixture()
	s := fx.subscriber(t, ownServiceID, awsconfig.EphemeralQueues{})
	fx.inner.subscribeErrs = []error{&snstypes.ThrottledException{}}

	_, err := s.Subscribe(context.Background(), sseTopic)

	require.Error(t, err)
	assert.False(t, fx.sqs.has(sseQueue(ownUUID)), "a failed start must not leave an untagged queue behind")
}

// If the context of Subscribe is cancelled mid-subscription, the untagged queue it created must still be deleted: no
// sweep would ever claim it.
func TestEphemeralSubscribeFailureDeletesItsQueueEvenIfContextIsCancelled(t *testing.T) {
	fx := newEphemeralFixture()
	s := fx.subscriber(t, ownServiceID, awsconfig.EphemeralQueues{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fx.inner.subscribeErrs = []error{context.Canceled}
	fx.inner.afterCreate = cancel

	_, err := s.Subscribe(ctx, sseTopic)

	require.ErrorIs(t, err, context.Canceled)
	assert.False(t, fx.sqs.has(sseQueue(ownUUID)), "the queue created before the cancellation was left behind without a heartbeat")
}

// A topic saturated by the orphans this fixes would make every new process fail to subscribe, and so crash at startup
// before its first sweep.
func TestEphemeralSubscribeAtLimitSweepsAndRetries(t *testing.T) {
	fx := newEphemeralFixture()
	s := fx.subscriber(t, ownServiceID, awsconfig.EphemeralQueues{})
	dead := fx.orphan(deadUUID, testNow.Add(-time.Hour), ago(2*time.Hour))
	peer := fx.orphan(peerUUID, testNow.Add(-time.Hour), ago(time.Minute))
	fx.sns.add("device-manager-device-_")
	fx.inner.limit = 3 // the topic is full: two SSE subscriptions and the durable one
	fx.inner.subscribeErrs = []error{&snstypes.FilterPolicyLimitExceededException{}, &snstypes.FilterPolicyLimitExceededException{}}

	_, err := s.subscribe(context.Background(), sseTopic)

	require.NoError(t, err, "the rescue sweep should have made room")
	assert.False(t, fx.sqs.has(dead))
	assert.True(t, fx.sqs.has(peer), "the rescue sweep must still keep live queues")
	assert.Contains(t, fx.sqs.tags(sseQueue(ownUUID)), heartbeatTagKey)
}

// --- Lifecycle ---

func TestEphemeralSubscribeStartsLoopsAndCloseStopsThem(t *testing.T) {
	fx := newEphemeralFixture()
	s := fx.subscriber(t, ownServiceID, awsconfig.EphemeralQueues{})
	dead := fx.orphan(deadUUID, testNow.Add(-time.Hour), ago(2*time.Hour))

	_, err := s.Subscribe(context.Background(), sseTopic)
	require.NoError(t, err)

	// The first sweep runs at startup, without waiting for sweep_interval.
	assert.Eventually(t, func() bool { return !fx.sqs.has(dead) }, 5*time.Second, 10*time.Millisecond)

	require.NoError(t, s.Close())
	assert.True(t, fx.inner.closed)
	assert.NoError(t, s.Close(), "Close must be idempotent")
}

// Close waits for the loops, so it must cancel the AWS calls they are blocked in rather than wait for them.
func TestEphemeralCloseInterruptsBlockedAWSCalls(t *testing.T) {
	fx := newEphemeralFixture()
	s := fx.subscriber(t, ownServiceID, awsconfig.EphemeralQueues{})
	s.conf.HeartbeatInterval = 10 * time.Millisecond // below what the configuration accepts, to reach the heartbeat quickly

	// The startup sweep blocks in ListQueues. The heartbeat of Subscribe must succeed, so that of the loop blocks later.
	entered := make(chan string, 2)
	hang := hangOn(entered, "ListQueues", "TagQueue")
	var subscribed atomic.Bool
	fx.sqs.hook = func(ctx context.Context, op string) error {
		if op == "TagQueue" && !subscribed.Load() {
			return nil
		}
		return hang(ctx, op)
	}
	_, err := s.Subscribe(context.Background(), sseTopic)
	require.NoError(t, err)
	subscribed.Store(true)

	for reached := map[string]bool{}; len(reached) < 2; {
		select {
		case op := <-entered:
			reached[op] = true
		case <-time.After(5 * time.Second):
			t.Fatalf("the sweep and the heartbeat did not both reach their AWS call, only %v", reached)
		}
	}

	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	select {
	case err := <-closed:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return while the sweep and the heartbeat were blocked in AWS calls")
	}
	assert.True(t, fx.inner.closed)
}

// Close cancels a running sweep; the "context canceled" failures that follow are the shutdown working, not warnings.
func TestEphemeralCloseDuringSweepLogsNoWarnings(t *testing.T) {
	for _, op := range []string{"ListSubscriptionsByTopic", "ListQueueTags", "Unsubscribe", "DeleteQueue"} {
		t.Run(op, func(t *testing.T) {
			fx := newEphemeralFixture()
			s := fx.subscriber(t, ownServiceID, awsconfig.EphemeralQueues{})
			entered := make(chan string, 1)
			fx.sqs.hook, fx.sns.hook = hangOn(entered, op), hangOn(entered, op)
			fx.orphan(deadUUID, testNow.Add(-time.Hour), ago(2*time.Hour))
			logs := capture(s)

			_, err := s.Subscribe(context.Background(), sseTopic)
			require.NoError(t, err)
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatalf("the sweep never reached %s", op)
			}
			require.NoError(t, s.Close())

			assert.Empty(t, messagesAt(logs, logrus.WarnLevel, ""), "a sweep interrupted by Close is not a failure")
		})
	}
}

// A Subscribe that races with Close can reach the point where it starts the loops after Close has returned. Loops
// started then run after Close promised that none would, and their WaitGroup.Add races with Close's Wait.
func TestEphemeralLoopsDoNotStartAfterClose(t *testing.T) {
	fx := newEphemeralFixture()
	s := fx.subscriber(t, ownServiceID, awsconfig.EphemeralQueues{})
	var sweeps atomic.Int32 // only a sweep lists queues
	fx.sqs.hook = func(_ context.Context, op string) error {
		if op == "ListQueues" {
			sweeps.Add(1)
		}
		return nil
	}
	_, err := s.subscribe(context.Background(), sseTopic) // the heartbeat has succeeded, so a sweep would run
	require.NoError(t, err)
	require.NoError(t, s.Close())

	s.startLoops()
	s.wg.Wait()

	assert.Zero(t, sweeps.Load(), "a sweep ran after Close")
}

// Run with -race: Subscribe starts the loops while Close waits for them.
func TestEphemeralSubscribeRacingWithClose(t *testing.T) {
	for range 100 {
		fx := newEphemeralFixture()
		s := fx.subscriber(t, ownServiceID, awsconfig.EphemeralQueues{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = s.Subscribe(context.Background(), sseTopic)
		}()
		go func() {
			defer wg.Done()
			assert.NoError(t, s.Close())
		}()
		wg.Wait()
		require.NoError(t, s.Close())
	}
}

// --- Sweep ---

func TestEphemeralSweepDeletesStaleQueueAfterUnsubscribing(t *testing.T) {
	fx := newEphemeralFixture()
	s := fx.subscriber(t, ownServiceID, awsconfig.EphemeralQueues{})
	_, err := s.subscribe(context.Background(), sseTopic)
	require.NoError(t, err)

	// Default timeout: 1 h.
	dead := fx.orphan(deadUUID, testNow.Add(-2*time.Hour), ago(61*time.Minute))
	*fx.calls = nil

	s.sweep(context.Background())

	assert.False(t, fx.sqs.has(dead), "stale queue was not deleted")
	assert.NotContains(t, fx.sns.endpoints(), queueARN(dead), "stale subscription was not removed")
	assert.Equal(t, []string{"Unsubscribe " + subscriptionArn(dead), "DeleteQueue " + dead}, *fx.calls,
		"the subscription must go before the queue, so that a failure never leaves a subscription to a missing queue")
}

func TestEphemeralSweepKeepsLiveAndOwnQueues(t *testing.T) {
	fx := newEphemeralFixture()
	s := fx.subscriber(t, ownServiceID, awsconfig.EphemeralQueues{})
	_, err := s.subscribe(context.Background(), sseTopic)
	require.NoError(t, err)

	peer := fx.orphan(peerUUID, testNow.Add(-time.Hour), ago(14*time.Minute))
	// A heartbeat from the future (clock skew between pods) is live.
	skewed := fx.orphan(deadUUID, testNow.Add(-time.Hour), ago(-time.Minute))

	s.sweep(context.Background())

	assert.True(t, fx.sqs.has(peer))
	assert.True(t, fx.sqs.has(skewed))
	assert.True(t, fx.sqs.has(sseQueue(ownUUID)))
	assert.Len(t, fx.sns.endpoints(), 3)
}

func TestEphemeralSweepNeverDeletesOwnQueue(t *testing.T) {
	fx := newEphemeralFixture()
	s := fx.subscriber(t, ownServiceID, awsconfig.EphemeralQueues{})
	_, err := s.subscribe(context.Background(), sseTopic)
	require.NoError(t, err)

	fx.now = testNow.Add(2 * time.Hour) // own tag is now two hours old

	s.sweep(context.Background())

	assert.True(t, fx.sqs.has(sseQueue(ownUUID)))
}

// While processes with different settings run side by side (during the rollout of a configuration change), a short
// timeout must never delete the live queue of a process that beats less often.
func TestEphemeralSweepRespectsLongerTimeoutDeclaredByOwner(t *testing.T) {
	fx := newEphemeralFixture()
	// This process considers a queue orphaned after 3 min.
	s := fx.subscriber(t, ownServiceID, awsconfig.EphemeralQueues{HeartbeatInterval: time.Minute, HeartbeatTimeout: 3 * time.Minute})
	_, err := s.subscribe(context.Background(), sseTopic)
	require.NoError(t, err)

	// A peer that beats every 5 min and declares a 15 min timeout.
	slow := fx.orphan(peerUUID, testNow.Add(-time.Hour), ago(4*time.Minute))
	fx.sqs.setTag(slow, heartbeatTimeoutTagKey, "900")
	// A peer that declares a shorter timeout than ours is still judged by ours.
	quick := fx.orphan(deadUUID, testNow.Add(-time.Hour), ago(2*time.Minute))
	fx.sqs.setTag(quick, heartbeatTimeoutTagKey, "60")

	s.sweep(context.Background())
	assert.True(t, fx.sqs.has(slow), "the live queue of a process with a longer heartbeat was deleted")
	assert.True(t, fx.sqs.has(quick))

	fx.now = testNow.Add(12 * time.Minute) // slow's heartbeat is now 16 min old
	s.beat(context.Background())
	s.sweep(context.Background())
	assert.False(t, fx.sqs.has(slow))
	assert.False(t, fx.sqs.has(quick))
}

// A timeout tag outlives the config that wrote it: an orphan tagged with a huge one must still go once its heartbeat
// is older than the maximum timeout.
func TestEphemeralSweepCapsTimeoutDeclaredByOwner(t *testing.T) {
	tests := []struct {
		name     string
		declared string
	}{
		{"above the maximum", "72000000"},               // 20000h
		{"overflowing a duration", "99999999999999999"}, // × time.Second overflows int64
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fx := newEphemeralFixture()
			s := fx.subscriber(t, ownServiceID, awsconfig.EphemeralQueues{})
			_, err := s.subscribe(context.Background(), sseTopic)
			require.NoError(t, err)
			young := fx.orphan(peerUUID, testNow.Add(-48*time.Hour), ago(awsconfig.MaxHeartbeatTimeout-time.Hour))
			fx.sqs.setTag(young, heartbeatTimeoutTagKey, tt.declared)
			old := fx.orphan(deadUUID, testNow.Add(-48*time.Hour), ago(awsconfig.MaxHeartbeatTimeout+time.Hour))
			fx.sqs.setTag(old, heartbeatTimeoutTagKey, tt.declared)

			s.sweep(context.Background())

			assert.True(t, fx.sqs.has(young), "a declared timeout up to the maximum is still honored")
			assert.False(t, fx.sqs.has(old), "a declared timeout above the maximum must not protect an orphan for good")
		})
	}
}

func TestEphemeralSweepLeavesUntaggedQueuesAlone(t *testing.T) {
	fx := newEphemeralFixture()
	s := fx.subscriber(t, ownServiceID, awsconfig.EphemeralQueues{})
	_, err := s.subscribe(context.Background(), sseTopic)
	require.NoError(t, err)
	untagged := fx.orphan(deadUUID, testNow.Add(-30*24*time.Hour), nil)

	s.sweep(context.Background())

	assert.True(t, fx.sqs.has(untagged), "a queue without a heartbeat is not one of this version's: it may be alive")
	assert.Contains(t, fx.sns.endpoints(), queueARN(untagged))
}

func TestEphemeralSweepIgnoresQueuesOutsideItsPattern(t *testing.T) {
	fx := newEphemeralFixture()
	s := fx.subscriber(t, ownServiceID, awsconfig.EphemeralQueues{})
	_, err := s.subscribe(context.Background(), sseTopic)
	require.NoError(t, err)

	others := []string{
		"device-manager-device-_",                // the durable queue of the Device Manager
		"device-manager-sse-not-a-uuid-device-_", // shares the prefix but not the shape
		"device-manager-sse-" + deadUUID + "x",   // UUID not followed by the topic separator
		"device-manager-sse-extra-" + deadUUID + "-device-_",
	}
	for _, name := range others {
		fx.sqs.add(name, testNow.Add(-30*24*time.Hour), ago(2*time.Hour))
		fx.sns.add(name)
	}

	s.sweep(context.Background())

	for _, name := range others {
		assert.True(t, fx.sqs.has(name), name)
	}
	assert.Len(t, fx.sns.endpoints(), 5)
}

func TestEphemeralSweepKeepsQueueWhenUnsubscribeFails(t *testing.T) {
	fx := newEphemeralFixture()
	s := fx.subscriber(t, ownServiceID, awsconfig.EphemeralQueues{})
	_, err := s.subscribe(context.Background(), sseTopic)
	require.NoError(t, err)
	dead := fx.orphan(deadUUID, testNow.Add(-time.Hour), ago(2*time.Hour))
	fx.sns.unsubErr = errors.New("AuthorizationError: sns:Unsubscribe")

	s.sweep(context.Background())

	assert.True(t, fx.sqs.has(dead), "deleting the queue would leave its subscription behind; the next sweep retries")
}

func TestEphemeralSweepRemovesSubscriptionsOfMissingQueues(t *testing.T) {
	fx := newEphemeralFixture()
	s := fx.subscriber(t, ownServiceID, awsconfig.EphemeralQueues{})
	_, err := s.subscribe(context.Background(), sseTopic)
	require.NoError(t, err)

	// The queue was deleted by hand, or by a process that failed to start.
	dangling := sseQueue(deadUUID)
	fx.sns.add(dangling)
	// A queue owned by another service is not ours to clean, even if missing.
	fx.sns.add("ca-certificate-_")

	s.sweep(context.Background())

	assert.NotContains(t, fx.sns.endpoints(), queueARN(dangling))
	assert.Contains(t, fx.sns.endpoints(), queueARN("ca-certificate-_"))
	assert.Contains(t, fx.sns.endpoints(), queueARN(sseQueue(ownUUID)))
}

// The topic may have subscribers in other accounts or regions: a queue missing here says nothing about theirs.
func TestEphemeralSweepKeepsSubscriptionsOfOtherAccountsAndRegions(t *testing.T) {
	fx := newEphemeralFixture()
	s := fx.subscriber(t, ownServiceID, awsconfig.EphemeralQueues{})
	_, err := s.subscribe(context.Background(), sseTopic)
	require.NoError(t, err)
	remote := []string{
		"arn:aws:sqs:eu-west-1:111111111111:" + sseQueue(deadUUID), // another account
		"arn:aws:sqs:us-east-1:000000000000:" + sseQueue(deadUUID), // another region
	}
	for i, endpoint := range remote {
		fx.sns.addSubscription(fmt.Sprintf("%s:sub-remote-%d", testTopicArn, i), endpoint)
	}

	s.sweep(context.Background())

	for _, endpoint := range remote {
		assert.Contains(t, fx.sns.endpoints(), endpoint)
	}
}

func TestEphemeralSweepToleratesConcurrentDeletion(t *testing.T) {
	fx := newEphemeralFixture()
	s := fx.subscriber(t, ownServiceID, awsconfig.EphemeralQueues{})
	_, err := s.subscribe(context.Background(), sseTopic)
	require.NoError(t, err)

	first := fx.orphan(deadUUID, testNow.Add(-time.Hour), ago(2*time.Hour))
	second := fx.orphan(peerUUID, testNow.Add(-time.Hour), ago(2*time.Hour))
	// Another pod removes the first queue's subscription between our listing and our unsubscribing.
	var once sync.Once
	fx.sns.hook = func(_ context.Context, op string) error {
		if op == "Unsubscribe" {
			once.Do(func() { fx.sns.remove(first) })
		}
		return nil
	}

	s.sweep(context.Background())

	assert.False(t, fx.sqs.has(first))
	assert.False(t, fx.sqs.has(second))
}

// SQS returns at most 1000 queues per ListQueues call, and the topics this fixes are saturated with far more orphan
// queues than that: the sweep must follow the pages, or it would only ever clean the first one.
func TestEphemeralSweepFollowsQueueListingPages(t *testing.T) {
	fx := newEphemeralFixture()
	fx.sqs.listPageSize = 2
	s := fx.subscriber(t, ownServiceID, awsconfig.EphemeralQueues{})
	_, err := s.subscribe(context.Background(), sseTopic)
	require.NoError(t, err)
	var dead []string
	for i := range 5 {
		dead = append(dead, fx.orphan(fmt.Sprintf("019b2f7c-0000-7000-8000-0000000001%02d", i), testNow.Add(-time.Hour), ago(2*time.Hour)))
	}
	live := fx.orphan(peerUUID, testNow.Add(-time.Hour), ago(time.Minute))
	fx.sqs.listCalls = 0

	s.sweep(context.Background())

	for _, name := range dead {
		assert.False(t, fx.sqs.has(name), "%s is on a later page and was not deleted", name)
	}
	assert.True(t, fx.sqs.has(live))
	assert.True(t, fx.sqs.has(sseQueue(ownUUID)))
	assert.Equal(t, 4, fx.sqs.listCalls, "7 queues at 2 per page are 4 pages")
}

// With thousands of leftover queues, the calls per queue bound the sweep: the attributes call is only made to delete
// a queue.
func TestEphemeralSweepInspectsQueuesWithTheFewestCalls(t *testing.T) {
	tests := []struct {
		name          string
		conf          awsconfig.EphemeralQueues
		queues        func(fx *ephemeralFixture)
		wantTagCalls  int
		wantAttrCalls int
	}{
		{
			name: "untagged queues are only listed",
			conf: awsconfig.EphemeralQueues{},
			queues: func(fx *ephemeralFixture) {
				fx.orphan(peerUUID, testNow.Add(-time.Hour), ago(time.Minute))
				fx.orphan(deadUUID, testNow.Add(-30*24*time.Hour), nil)
				fx.orphan("019b2f7c-0000-7000-8000-000000000004", testNow.Add(-30*24*time.Hour), nil)
			},
			wantTagCalls: 3,
		},
		{
			name: "a live queue needs no attributes",
			conf: awsconfig.EphemeralQueues{},
			queues: func(fx *ephemeralFixture) {
				fx.orphan(peerUUID, testNow.Add(-time.Hour), ago(time.Minute))
			},
			wantTagCalls: 1,
		},
		{
			name: "a stale queue needs its ARN to find its subscription",
			conf: awsconfig.EphemeralQueues{},
			queues: func(fx *ephemeralFixture) {
				fx.orphan(deadUUID, testNow.Add(-time.Hour), ago(2*time.Hour))
			},
			wantTagCalls:  1,
			wantAttrCalls: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fx := newEphemeralFixture()
			s := fx.subscriber(t, ownServiceID, tt.conf)
			_, err := s.subscribe(context.Background(), sseTopic)
			require.NoError(t, err)
			tt.queues(fx)
			fx.sqs.listTagsCalls, fx.sqs.attrsCalls = 0, 0

			s.sweep(context.Background())

			assert.Equal(t, tt.wantTagCalls, fx.sqs.listTagsCalls, "ListQueueTags calls")
			assert.Equal(t, tt.wantAttrCalls, fx.sqs.attrsCalls, "GetQueueAttributes calls")
		})
	}
}

func TestEphemeralWithoutUUIDServiceIDOnlyBeats(t *testing.T) {
	fx := newEphemeralFixture()
	s := fx.subscriber(t, "device-manager-sse", awsconfig.EphemeralQueues{})
	_, err := s.subscribe(context.Background(), sseTopic)
	require.NoError(t, err)

	dead := fx.orphan(deadUUID, testNow.Add(-30*24*time.Hour), ago(2*time.Hour))
	s.sweep(context.Background())

	assert.Contains(t, fx.sqs.tags(sqsQueueName("device-manager-sse", sseTopic)), heartbeatTagKey)
	assert.True(t, fx.sqs.has(dead), "without a per-process UUID the subscriber cannot tell its peers' queues apart")
}

// --- Fakes ---

const (
	testTopicArn  = "arn:aws:sns:eu-west-1:000000000000:lamassu-events-v2"
	ownUUID       = "019b2f7c-0000-7000-8000-000000000001"
	peerUUID      = "019b2f7c-0000-7000-8000-000000000002"
	deadUUID      = "019b2f7c-0000-7000-8000-000000000003"
	ownServiceID  = "device-manager-sse-" + ownUUID
	peerServiceID = "device-manager-sse-" + peerUUID
	sseTopic      = "device.#"
)

var testNow = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

func sseQueue(uuid string) string { return sqsQueueName("device-manager-sse-"+uuid, sseTopic) }

func queueURL(name string) string { return "http://sqs.local/000000000000/" + name }

func queueARN(name string) string { return "arn:aws:sqs:eu-west-1:000000000000:" + name }

func subscriptionArn(queue string) string { return testTopicArn + ":sub-" + queue }

func ago(d time.Duration) *time.Time {
	t := testNow.Add(-d)
	return &t
}

// queueNameReuseDelay is how long SQS refuses to create a queue with the name of one just deleted.
const queueNameReuseDelay = 60 * time.Second

// callHook is called at the start of every call to a fake, with the name of its operation. The error it returns
// fails the call, so a test can make a call hang until its context is cancelled, count it, or change the fake.
type callHook func(ctx context.Context, op string) error

type hooked struct{ hook callHook }

// begin runs the hook of a call and then fails it if its context is done, as the AWS SDK does.
func (h hooked) begin(ctx context.Context, op string) error {
	if h.hook != nil {
		if err := h.hook(ctx, op); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// hangOn returns a hook that blocks the calls named in ops until their context is cancelled, as an AWS call does while
// the network or the service hangs. It sends the name of each such call on entered, unless that is full.
func hangOn(entered chan<- string, ops ...string) callHook {
	return func(ctx context.Context, op string) error {
		if !slices.Contains(ops, op) {
			return nil
		}
		select {
		case entered <- op:
		default:
		}
		<-ctx.Done()
		return ctx.Err()
	}
}

type fakeQueue struct {
	tags    map[string]string
	created time.Time
}

type fakeSQS struct {
	mu        sync.Mutex
	queues    map[string]*fakeQueue
	deletedAt map[string]time.Time
	clock     func() time.Time
	calls     *[]string
	hooked

	tagErr    error
	listErr   error
	deleteErr error
	urlErrs   int            // GetQueueUrl fails this many more times
	invisible map[string]int // existing queues that listings omit and GetQueueUrl reports missing this many more times

	listPageSize  int // caps a ListQueues page, so that a listing spans pages without a thousand queues
	listCalls     int
	listTagsCalls int
	attrsCalls    int
}

// create makes a queue as CreateQueue does: a no-op for an existing queue, and refused for 60 s after a queue with
// that name was deleted.
func (f *fakeSQS) create(name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.queues[name]; ok {
		return nil
	}
	if at, ok := f.deletedAt[name]; ok && f.clock().Sub(at) < queueNameReuseDelay {
		return &sqstypes.QueueDeletedRecently{}
	}
	f.queues[name] = &fakeQueue{tags: map[string]string{}, created: f.clock()}
	return nil
}

// remove deletes a queue as another process would.
func (f *fakeSQS) remove(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.queues, name)
	f.deletedAt[name] = f.clock()
}

func (f *fakeSQS) add(name string, created time.Time, heartbeat *time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	q := &fakeQueue{tags: map[string]string{}, created: created}
	if heartbeat != nil {
		q.tags[heartbeatTagKey] = strconv.FormatInt(heartbeat.Unix(), 10)
	}
	f.queues[name] = q
}

func (f *fakeSQS) has(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.queues[name]
	return ok
}

// tags returns a copy of the tags of a queue, nil if it does not exist.
func (f *fakeSQS) tags(name string) map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	q, ok := f.queues[name]
	if !ok {
		return nil
	}
	out := map[string]string{}
	for k, v := range q.tags {
		out[k] = v
	}
	return out
}

func (f *fakeSQS) setTag(name, key, value string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queues[name].tags[key] = value
}

func (f *fakeSQS) ListQueues(ctx context.Context, in *sqs.ListQueuesInput, _ ...func(*sqs.Options)) (*sqs.ListQueuesOutput, error) {
	if err := f.begin(ctx, "ListQueues"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listErr != nil {
		return nil, f.listErr
	}
	f.listCalls++
	if f.listCalls > 1000 {
		return nil, errors.New("the listing never ends: the caller does not follow NextToken")
	}

	var urls []string
	for name := range f.queues {
		if strings.HasPrefix(name, aws.ToString(in.QueueNamePrefix)) && f.invisible[name] == 0 {
			urls = append(urls, queueURL(name))
		}
	}
	slices.Sort(urls)

	size := 1000 // what SQS returns at most, and without MaxResults
	if in.MaxResults != nil {
		size = min(size, int(*in.MaxResults))
	}
	if f.listPageSize > 0 {
		size = min(size, f.listPageSize)
	}
	start := 0
	if in.NextToken != nil {
		start, _ = strconv.Atoi(*in.NextToken)
	}
	start = min(start, len(urls))
	end := min(start+size, len(urls))
	out := &sqs.ListQueuesOutput{QueueUrls: urls[start:end]}
	if end < len(urls) {
		out.NextToken = aws.String(strconv.Itoa(end))
	}
	return out, nil
}

func (f *fakeSQS) ListQueueTags(ctx context.Context, in *sqs.ListQueueTagsInput, _ ...func(*sqs.Options)) (*sqs.ListQueueTagsOutput, error) {
	if err := f.begin(ctx, "ListQueueTags"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.listTagsCalls++
	f.mu.Unlock()
	tags := f.tags(queueNameOfURL(aws.ToString(in.QueueUrl)))
	if tags == nil {
		return nil, &sqstypes.QueueDoesNotExist{}
	}
	return &sqs.ListQueueTagsOutput{Tags: tags}, nil
}

func (f *fakeSQS) TagQueue(ctx context.Context, in *sqs.TagQueueInput, _ ...func(*sqs.Options)) (*sqs.TagQueueOutput, error) {
	if err := f.begin(ctx, "TagQueue"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.tagErr != nil {
		return nil, f.tagErr
	}
	q, ok := f.queues[queueNameOfURL(aws.ToString(in.QueueUrl))]
	if !ok {
		return nil, &sqstypes.QueueDoesNotExist{}
	}
	for k, v := range in.Tags {
		q.tags[k] = v
	}
	return &sqs.TagQueueOutput{}, nil
}

func (f *fakeSQS) GetQueueUrl(ctx context.Context, in *sqs.GetQueueUrlInput, _ ...func(*sqs.Options)) (*sqs.GetQueueUrlOutput, error) {
	if err := f.begin(ctx, "GetQueueUrl"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.urlErrs > 0 {
		f.urlErrs--
		return nil, errors.New("throttled")
	}
	name := aws.ToString(in.QueueName)
	if _, ok := f.queues[name]; !ok {
		return nil, &sqstypes.QueueDoesNotExist{}
	}
	if f.invisible[name] > 0 {
		f.invisible[name]--
		return nil, &sqstypes.QueueDoesNotExist{}
	}
	return &sqs.GetQueueUrlOutput{QueueUrl: aws.String(queueURL(name))}, nil
}

func (f *fakeSQS) GetQueueAttributes(ctx context.Context, in *sqs.GetQueueAttributesInput, _ ...func(*sqs.Options)) (*sqs.GetQueueAttributesOutput, error) {
	if err := f.begin(ctx, "GetQueueAttributes"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.attrsCalls++
	name := queueNameOfURL(aws.ToString(in.QueueUrl))
	q, ok := f.queues[name]
	if !ok {
		return nil, &sqstypes.QueueDoesNotExist{}
	}
	return &sqs.GetQueueAttributesOutput{Attributes: map[string]string{
		string(sqstypes.QueueAttributeNameQueueArn):         queueARN(name),
		string(sqstypes.QueueAttributeNameCreatedTimestamp): strconv.FormatInt(q.created.Unix(), 10),
	}}, nil
}

func (f *fakeSQS) DeleteQueue(ctx context.Context, in *sqs.DeleteQueueInput, _ ...func(*sqs.Options)) (*sqs.DeleteQueueOutput, error) {
	if err := f.begin(ctx, "DeleteQueue"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	name := queueNameOfURL(aws.ToString(in.QueueUrl))
	*f.calls = append(*f.calls, "DeleteQueue "+name)
	if f.deleteErr != nil {
		return nil, f.deleteErr
	}
	if _, ok := f.queues[name]; !ok {
		return nil, &sqstypes.QueueDoesNotExist{}
	}
	delete(f.queues, name)
	f.deletedAt[name] = f.clock()
	return &sqs.DeleteQueueOutput{}, nil
}

type fakeSNS struct {
	mu       sync.Mutex
	subs     []snstypes.Subscription
	unsubErr error
	calls    *[]string
	hooked
}

func (f *fakeSNS) add(queue string) { f.addSubscription(subscriptionArn(queue), queueARN(queue)) }

func (f *fakeSNS) addSubscription(subArn, endpoint string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.subs = append(f.subs, snstypes.Subscription{
		SubscriptionArn: aws.String(subArn),
		Endpoint:        aws.String(endpoint),
		Protocol:        aws.String("sqs"),
		TopicArn:        aws.String(testTopicArn),
	})
}

func (f *fakeSNS) remove(queue string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.subs = slices.DeleteFunc(f.subs, func(s snstypes.Subscription) bool { return aws.ToString(s.Endpoint) == queueARN(queue) })
}

func (f *fakeSNS) endpoints() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, s := range f.subs {
		out = append(out, aws.ToString(s.Endpoint))
	}
	return out
}

// ListSubscriptionsByTopic returns one subscription per page, to exercise pagination.
func (f *fakeSNS) ListSubscriptionsByTopic(ctx context.Context, in *sns.ListSubscriptionsByTopicInput, _ ...func(*sns.Options)) (*sns.ListSubscriptionsByTopicOutput, error) {
	if err := f.begin(ctx, "ListSubscriptionsByTopic"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	start := 0
	if in.NextToken != nil {
		start, _ = strconv.Atoi(*in.NextToken)
	}
	out := &sns.ListSubscriptionsByTopicOutput{}
	if start < len(f.subs) {
		out.Subscriptions = f.subs[start : start+1]
	}
	if start+1 < len(f.subs) {
		out.NextToken = aws.String(strconv.Itoa(start + 1))
	}
	return out, nil
}

func (f *fakeSNS) Unsubscribe(ctx context.Context, in *sns.UnsubscribeInput, _ ...func(*sns.Options)) (*sns.UnsubscribeOutput, error) {
	if err := f.begin(ctx, "Unsubscribe"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	arn := aws.ToString(in.SubscriptionArn)
	*f.calls = append(*f.calls, "Unsubscribe "+arn)
	if f.unsubErr != nil {
		return nil, f.unsubErr
	}
	for i, s := range f.subs {
		if aws.ToString(s.SubscriptionArn) == arn {
			f.subs = slices.Delete(f.subs, i, i+1)
			return &sns.UnsubscribeOutput{}, nil
		}
	}
	return nil, &snstypes.NotFoundException{}
}

// fakeInner stands in for the watermill SNS subscriber: it creates the queue and its subscription when missing.
type fakeInner struct {
	sqs       *fakeSQS
	sns       *fakeSNS
	serviceID string
	initErr   error
	closed    bool
	// subscribeErrs fail the next Subscribe calls after the queue is created, as SNS does when it refuses the
	// subscription. A FilterPolicyLimitExceededException is lifted once fewer than limit subscriptions remain.
	subscribeErrs []error
	limit         int
	// afterCreate runs once a failing Subscribe has created the queue, before it reports the error.
	afterCreate func()
}

func (f *fakeInner) Subscribe(ctx context.Context, topic string) (<-chan *message.Message, error) {
	if len(f.subscribeErrs) > 0 {
		err := f.subscribeErrs[0]
		f.subscribeErrs = f.subscribeErrs[1:]
		var limitErr *snstypes.FilterPolicyLimitExceededException
		if !errors.As(err, &limitErr) || len(f.sns.endpoints()) >= f.limit {
			if cerr := f.sqs.create(sqsQueueName(f.serviceID, topic)); cerr != nil {
				return nil, cerr
			}
			if f.afterCreate != nil {
				f.afterCreate()
			}
			return nil, fmt.Errorf("cannot subscribe to SNS: %w", err)
		}
	}
	if err := f.SubscribeInitializeWithContext(ctx, topic); err != nil {
		return nil, err
	}
	return make(chan *message.Message), nil
}

func (f *fakeInner) SubscribeInitializeWithContext(_ context.Context, topic string) error {
	if f.initErr != nil {
		return f.initErr
	}
	name := sqsQueueName(f.serviceID, topic)
	if err := f.sqs.create(name); err != nil {
		return fmt.Errorf("cannot create queue %s: %w", name, err)
	}
	if !slices.Contains(f.sns.endpoints(), queueARN(name)) {
		f.sns.add(name)
	}
	return nil
}

func (f *fakeInner) Close() error {
	f.closed = true
	return nil
}

type ephemeralFixture struct {
	sqs   *fakeSQS
	sns   *fakeSNS
	inner *fakeInner
	calls *[]string
	now   time.Time
}

func newEphemeralFixture() *ephemeralFixture {
	calls := &[]string{}
	fx := &ephemeralFixture{calls: calls, now: testNow}
	fx.sqs = &fakeSQS{
		queues:    map[string]*fakeQueue{},
		deletedAt: map[string]time.Time{},
		invisible: map[string]int{},
		clock:     func() time.Time { return fx.now },
		calls:     calls,
	}
	fx.sns = &fakeSNS{calls: calls}
	fx.inner = &fakeInner{sqs: fx.sqs, sns: fx.sns, serviceID: ownServiceID}
	return fx
}

// subscriber builds the subscriber under test without its background loops, so that tests drive heartbeats and
// sweeps themselves.
func (fx *ephemeralFixture) subscriber(t *testing.T, serviceID string, conf awsconfig.EphemeralQueues) *ephemeralSubscriber {
	t.Helper()
	fx.inner.serviceID = serviceID
	return fx.build(t, fx.inner, serviceID, conf)
}

// process builds the subscriber of another process, with its own watermill subscriber, on the same fake AWS.
func (fx *ephemeralFixture) process(t *testing.T, serviceID string, conf awsconfig.EphemeralQueues) *ephemeralSubscriber {
	t.Helper()
	return fx.build(t, &fakeInner{sqs: fx.sqs, sns: fx.sns, serviceID: serviceID}, serviceID, conf)
}

func (fx *ephemeralFixture) build(t *testing.T, inner *fakeInner, serviceID string, conf awsconfig.EphemeralQueues) *ephemeralSubscriber {
	t.Helper()
	eff, err := conf.Effective()
	require.NoError(t, err)
	return newEphemeralSubscriber(inner, serviceID, eff, ephemeralDeps{
		sqs:      fx.sqs,
		sns:      fx.sns,
		topicArn: testTopicArn,
		now:      func() time.Time { return fx.now },
	}, helpers.SetupLogger(cconfig.Debug, "test", "ephemeral"))
}

// orphan creates a peer queue and its subscription with the given heartbeat (nil: untagged)
// and creation time.
func (fx *ephemeralFixture) orphan(uuid string, created time.Time, heartbeat *time.Time) string {
	name := sseQueue(uuid)
	fx.sqs.add(name, created, heartbeat)
	fx.sns.add(name)
	return name
}

// capture records what the subscriber logs.
func capture(s *ephemeralSubscriber) *logtest.Hook { return logtest.NewLocal(s.logger.Logger) }

// messagesAt returns the messages logged at level that contain substr.
func messagesAt(h *logtest.Hook, level logrus.Level, substr string) []string {
	var out []string
	for _, e := range h.AllEntries() {
		if e.Level == level && strings.Contains(e.Message, substr) {
			out = append(out, e.Message)
		}
	}
	return out
}
