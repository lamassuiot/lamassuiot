package aws

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	wsqs "github.com/ThreeDotsLabs/watermill-aws/sqs"
	"github.com/ThreeDotsLabs/watermill/message"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	snstypes "github.com/aws/aws-sdk-go-v2/service/sns/types"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	sqstypes "github.com/aws/aws-sdk-go-v2/service/sqs/types"
	awsconfig "github.com/lamassuiot/lamassuiot/v4/engines/eventbus/aws/config"
	"github.com/sirupsen/logrus"
)

// heartbeatTagKey is the SQS queue tag that holds the Unix time, in seconds, of the owner's last heartbeat.
const heartbeatTagKey = "lamassu:heartbeat"

// heartbeatTimeoutTagKey holds the owner's HeartbeatTimeout, in seconds. The sweep uses the longer of both, so a
// short timeout never deletes the live queue of a process that beats less often.
const heartbeatTimeoutTagKey = "lamassu:heartbeat-timeout"

// sqsAPI is the part of the SQS client the ephemeral subscriber uses.
type sqsAPI interface {
	ListQueues(context.Context, *sqs.ListQueuesInput, ...func(*sqs.Options)) (*sqs.ListQueuesOutput, error)
	ListQueueTags(context.Context, *sqs.ListQueueTagsInput, ...func(*sqs.Options)) (*sqs.ListQueueTagsOutput, error)
	TagQueue(context.Context, *sqs.TagQueueInput, ...func(*sqs.Options)) (*sqs.TagQueueOutput, error)
	GetQueueUrl(context.Context, *sqs.GetQueueUrlInput, ...func(*sqs.Options)) (*sqs.GetQueueUrlOutput, error)
	GetQueueAttributes(context.Context, *sqs.GetQueueAttributesInput, ...func(*sqs.Options)) (*sqs.GetQueueAttributesOutput, error)
	DeleteQueue(context.Context, *sqs.DeleteQueueInput, ...func(*sqs.Options)) (*sqs.DeleteQueueOutput, error)
}

// snsAPI is the part of the SNS client the ephemeral subscriber uses.
type snsAPI interface {
	ListSubscriptionsByTopic(context.Context, *sns.ListSubscriptionsByTopicInput, ...func(*sns.Options)) (*sns.ListSubscriptionsByTopicOutput, error)
	Unsubscribe(context.Context, *sns.UnsubscribeInput, ...func(*sns.Options)) (*sns.UnsubscribeOutput, error)
}

// queueSubscriber is watermill's SNS subscriber. SubscribeInitializeWithContext creates the queue and its
// subscription if they are missing, and does nothing otherwise.
type queueSubscriber interface {
	message.Subscriber
	SubscribeInitializeWithContext(ctx context.Context, topic string) error
}

// ephemeralDeps are the AWS clients of an ephemeralSubscriber, and its clock.
type ephemeralDeps struct {
	sqs      sqsAPI
	sns      snsAPI
	topicArn string
	now      func() time.Time
}

// uuidPattern matches the per-process UUID that ends an ephemeral serviceID.
const uuidPattern = `[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`

var trailingUUID = regexp.MustCompile(`^(.+-)` + uuidPattern + `$`)

// ephemeralSubscriber wraps the subscriber of a per-process serviceID ("device-manager-sse-<uuid>"). SQS has no
// auto-delete, so it tags its queues with a heartbeat and deletes those of other processes whose heartbeat stopped.
type ephemeralSubscriber struct {
	ephemeralDeps
	inner     queueSubscriber
	serviceID string
	conf      awsconfig.EphemeralQueues
	logger    *logrus.Entry

	// candidate matches the queue names of other processes of the same kind; nil disables the sweep.
	candidate *regexp.Regexp
	prefix    string // of the names candidate matches
	ownPrefix string // of the names of this process's queues
	arnPrefix string // of the ARNs of the queues in the topic's account and region, the only ones it can check

	ctx       context.Context // cancelled by Close
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	closeOnce sync.Once
	closeErr  error

	mu      sync.Mutex // guards the fields below, and the start and cancellation of the loops
	topics  []string   // subscribed so far
	beaten  bool       // a heartbeat has run
	beatErr error      // why the last heartbeat failed, nil if it succeeded
	started bool       // the loops are running
}

// newEphemeralSubscriber expects conf with defaults applied (awsconfig.EphemeralQueues.Effective).
func newEphemeralSubscriber(inner queueSubscriber, serviceID string, conf awsconfig.EphemeralQueues, deps ephemeralDeps, logger *logrus.Entry) *ephemeralSubscriber {
	ctx, cancel := context.WithCancel(context.Background())
	s := &ephemeralSubscriber{
		ephemeralDeps: deps,
		inner:         inner,
		serviceID:     serviceID,
		conf:          conf,
		logger:        logger,
		// Queue names are built from the serviceID with "." and "#" replaced; build the prefix the same way.
		ownPrefix: sqsQueueName(serviceID, ""),
		// "arn:aws:sns:eu-west-1:123456789012:topic" gives "arn:aws:sqs:eu-west-1:123456789012:".
		arnPrefix: strings.Replace(deps.topicArn[:strings.LastIndex(deps.topicArn, ":")+1], ":sns:", ":sqs:", 1),
		ctx:       ctx,
		cancel:    cancel,
	}
	if m := trailingUUID.FindStringSubmatch(strings.TrimSuffix(s.ownPrefix, "-")); m != nil {
		s.prefix = m[1]
		s.candidate = regexp.MustCompile(`^` + regexp.QuoteMeta(s.prefix) + uuidPattern + `-`)
	} else {
		logger.Warnf("ephemeral subscriber %q does not end in a UUID: its queue will carry a heartbeat, but it will not clean up orphan queues", serviceID)
	}
	return s
}

// Subscribe subscribes to topic and, on the first call, starts the heartbeat and the sweep.
func (s *ephemeralSubscriber) Subscribe(ctx context.Context, topic string) (<-chan *message.Message, error) {
	ch, err := s.subscribe(ctx, topic)
	if err != nil {
		return nil, err
	}
	s.startLoops()
	return ch, nil
}

// subscribe creates the subscription; the queue is born tagged (ephemeralCreateQueueInput). On a full topic it sweeps and retries once, so a saturated
// deployment does not crash-loop; on failure it deletes the queue it created, whose heartbeat nobody would renew.
func (s *ephemeralSubscriber) subscribe(ctx context.Context, topic string) (<-chan *message.Message, error) {
	ch, err := s.inner.Subscribe(ctx, topic)
	if isSubscriptionLimit(err) && s.candidate != nil {
		s.logger.Warnf("SNS refused the subscription of %s because the topic is at its subscription limit; removing orphan subscriptions and retrying once: %s", s.serviceID, err)
		s.sweepOrphans(ctx) // without the heartbeat check of sweep: this is what keeps the process alive
		ch, err = s.inner.Subscribe(ctx, topic)
	}
	if err != nil {
		s.discard(ctx, sqsQueueName(s.serviceID, topic))
		return nil, err
	}

	s.mu.Lock()
	s.topics = append(s.topics, topic)
	s.mu.Unlock()
	s.beat(ctx)
	return ch, nil
}

// beat recreates the queues and subscriptions that another process removed, then refreshes their heartbeat tag. Only
// the tag decides whether the sweep may run: subscribing may fail on a full topic, which the sweep frees.
func (s *ephemeralSubscriber) beat(ctx context.Context) {
	s.mu.Lock()
	topics := slices.Clone(s.topics)
	s.mu.Unlock()

	var errs []error
	for _, topic := range topics {
		name := sqsQueueName(s.serviceID, topic)
		if err := s.inner.SubscribeInitializeWithContext(ctx, topic); err != nil {
			s.warnf(ctx, "could not make sure that ephemeral queue %s and its subscription exist (events published meanwhile are lost); the next heartbeat retries: %s", name, err)
		}
		if err := s.tag(ctx, name); err != nil {
			errs = append(errs, fmt.Errorf("queue %s: %w", name, err))
		}
	}
	s.setBeatResult(ctx, errors.Join(errs...))
}

func (s *ephemeralSubscriber) tag(ctx context.Context, name string) error {
	out, err := s.sqs.GetQueueUrl(ctx, &sqs.GetQueueUrlInput{QueueName: aws.String(name)})
	if err != nil {
		return fmt.Errorf("resolving the queue URL: %w", err)
	}
	_, err = s.sqs.TagQueue(ctx, &sqs.TagQueueInput{QueueUrl: out.QueueUrl, Tags: heartbeatTags(s.conf, s.now())})
	if err != nil {
		return fmt.Errorf("tagging the queue: %w", err)
	}
	return nil
}

// heartbeatTags are the tags that mark a queue as alive at now.
func heartbeatTags(conf awsconfig.EphemeralQueues, now time.Time) map[string]string {
	return map[string]string{
		heartbeatTagKey:        strconv.FormatInt(now.Unix(), 10),
		heartbeatTimeoutTagKey: strconv.FormatInt(int64(conf.HeartbeatTimeout/time.Second), 10),
	}
}

// ephemeralCreateQueueInput creates the queues already tagged, so that no queue exists without a heartbeat: a
// process that died between creating its queue and its first beat would leave one that no sweep ages. The beat only
// renews the tags.
func ephemeralCreateQueueInput(conf awsconfig.EphemeralQueues, now func() time.Time) wsqs.GenerateCreateQueueInputFunc {
	return func(ctx context.Context, name wsqs.QueueName, attrs wsqs.QueueConfigAttributes) (*sqs.CreateQueueInput, error) {
		input, err := wsqs.GenerateCreateQueueInputDefault(ctx, name, attrs)
		if err != nil {
			return nil, err
		}
		input.Tags = heartbeatTags(conf, now())
		return input, nil
	}
}

// setBeatResult records the outcome of a heartbeat, warning only when a failure streak starts.
func (s *ephemeralSubscriber) setBeatResult(ctx context.Context, err error) {
	s.mu.Lock()
	wasFailing := s.beaten && s.beatErr != nil
	s.beaten, s.beatErr = true, err
	s.mu.Unlock()

	switch {
	case err != nil && errors.Is(ctx.Err(), context.Canceled): // closing
	case err != nil && !wasFailing:
		s.logger.Warnf("could not refresh the heartbeat of the ephemeral queues; orphan queue cleanup is paused until it succeeds: %s", err)
	case err != nil:
		s.logger.Debugf("could not refresh the heartbeat of the ephemeral queues: %s", err)
	case wasFailing:
		s.logger.Infof("heartbeat of the ephemeral queues recovered; orphan queue cleanup resumes")
	}
}

// healthy reports whether the last heartbeat refreshed the tag of every queue of this process.
func (s *ephemeralSubscriber) healthy() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.beaten && s.beatErr == nil
}

// sweep removes the orphans of other processes, unless this process cannot refresh its own heartbeat: then the others
// probably cannot either (a missing permission, an outage) and only look dead.
func (s *ephemeralSubscriber) sweep(ctx context.Context) {
	if s.candidate == nil {
		return
	}
	if !s.healthy() {
		s.mu.Lock()
		err := s.beatErr
		s.mu.Unlock()
		s.warnf(ctx, "skipping orphan queue cleanup: this process could not refresh its own heartbeat: %v", err)
		return
	}
	s.sweepOrphans(ctx)
}

// startLoops starts the heartbeat and the sweep once, unless closed. It holds mu, under which Close cancels, so that
// wg.Add never races with Close's Wait.
func (s *ephemeralSubscriber) startLoops() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started || s.ctx.Err() != nil {
		return
	}
	s.started = true
	s.wg.Add(2)
	go func() {
		defer s.wg.Done()
		s.every(s.conf.HeartbeatInterval, s.beat)
	}()
	go func() {
		defer s.wg.Done()
		s.sweep(s.ctx)
		s.every(s.conf.SweepInterval, s.sweep)
	}()
}

func (s *ephemeralSubscriber) every(interval time.Duration, fn func(context.Context)) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			fn(s.ctx)
		}
	}
}

// Close stops the loops and the underlying subscriber. The queue stays: another process removes it after
// HeartbeatTimeout.
func (s *ephemeralSubscriber) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.cancel()
		s.mu.Unlock()
		s.wg.Wait()
		s.closeErr = s.inner.Close()
	})
	return s.closeErr
}

// warnf logs a failure, unless it is only a call cancelled because the subscriber is closing.
func (s *ephemeralSubscriber) warnf(ctx context.Context, format string, args ...any) {
	if errors.Is(ctx.Err(), context.Canceled) {
		return
	}
	s.logger.Warnf(format, args...)
}

func isQueueNotExist(err error) bool {
	var notExist *sqstypes.QueueDoesNotExist
	return errors.As(err, &notExist)
}

func isSubscriptionLimit(err error) bool {
	var filterPolicies *snstypes.FilterPolicyLimitExceededException
	var subscriptions *snstypes.SubscriptionLimitExceededException
	return errors.As(err, &filterPolicies) || errors.As(err, &subscriptions)
}
