package aws

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	snstypes "github.com/aws/aws-sdk-go-v2/service/sns/types"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	sqstypes "github.com/aws/aws-sdk-go-v2/service/sqs/types"
)

// discardTimeout bounds the cleanup of a queue whose subscription failed (see discard).
const discardTimeout = 10 * time.Second

// sweepOrphans deletes the queues of other processes whose heartbeat is older than HeartbeatTimeout, subscriptions
// first, and removes the subscriptions whose queue no longer exists.
func (s *ephemeralSubscriber) sweepOrphans(ctx context.Context) {
	queues, err := s.listQueues(ctx)
	if err != nil {
		s.warnf(ctx, "orphan queue cleanup: could not list queues with prefix %s: %s", s.prefix, err)
		return
	}
	subs, err := s.listSubscriptions(ctx)
	if err != nil {
		s.warnf(ctx, "orphan queue cleanup: could not list the subscriptions of %s: %s", s.topicArn, err)
		return
	}

	now := s.now()
	listed := map[string]bool{}
	for _, url := range queues {
		name := queueNameOfURL(url)
		if !s.candidate.MatchString(name) {
			continue
		}
		listed[name] = true
		if s.isOwn(name) {
			continue
		}
		arn, reason, err := s.staleness(ctx, url, now)
		if err != nil {
			if !isQueueNotExist(err) {
				s.warnf(ctx, "orphan queue cleanup: could not inspect queue %s: %s", name, err)
			}
			continue
		}
		if reason != "" {
			s.deleteQueue(ctx, name, url, subs[arn], reason)
		}
	}

	// Subscriptions whose queue is gone (deleted by hand, or by a failed start) still count against the topic quota.
	// Only queues in this account and region can be checked.
	for endpoint, subArns := range subs {
		name := queueNameOfARN(endpoint)
		if !strings.HasPrefix(endpoint, s.arnPrefix) || listed[name] || !s.candidate.MatchString(name) || s.isOwn(name) {
			continue
		}
		// Confirm the queue is missing: it may be newer than the listing. If SQS is still wrong about a new queue, its
		// owner's next heartbeat restores the subscription.
		_, err := s.sqs.GetQueueUrl(ctx, &sqs.GetQueueUrlInput{QueueName: aws.String(name)})
		if err == nil {
			continue
		}
		if !isQueueNotExist(err) {
			s.warnf(ctx, "orphan queue cleanup: could not check queue %s: %s", name, err)
			continue
		}
		if s.unsubscribeAll(ctx, name, subArns) {
			s.logger.Infof("orphan queue cleanup: removed the subscription of missing queue %s", name)
		}
	}
}

// isOwn reports whether a queue is one of this process's: every one of them is named after its serviceID.
func (s *ephemeralSubscriber) isOwn(name string) bool { return strings.HasPrefix(name, s.ownPrefix) }

// staleness returns why a queue is an orphan ("" if it is not) and its ARN. It reads the tags first: most queues
// need nothing more, which saves a call per queue when thousands are left over.
func (s *ephemeralSubscriber) staleness(ctx context.Context, url string, now time.Time) (arn, reason string, err error) {
	tags, err := s.sqs.ListQueueTags(ctx, &sqs.ListQueueTagsInput{QueueUrl: aws.String(url)})
	if err != nil {
		return "", "", fmt.Errorf("listing the queue tags: %w", err)
	}
	if raw, ok := tags.Tags[heartbeatTagKey]; ok {
		secs, perr := strconv.ParseInt(raw, 10, 64)
		if perr != nil {
			s.logger.Warnf("orphan queue cleanup: queue %s has an unreadable %s tag %q; leaving it alone", url, heartbeatTagKey, raw)
			return "", "", nil
		}
		age := now.Sub(time.Unix(secs, 0))
		timeout := s.conf.HeartbeatTimeout
		if declared, derr := strconv.ParseInt(tags.Tags[heartbeatTimeoutTagKey], 10, 64); derr == nil {
			timeout = max(timeout, time.Duration(declared)*time.Second)
		}
		if age <= timeout {
			return "", "", nil
		}
		attrs, err := s.queueAttributes(ctx, url)
		if err != nil {
			return "", "", err
		}
		return attrs[string(sqstypes.QueueAttributeNameQueueArn)], "heartbeat " + age.Truncate(time.Second).String() + " old", nil
	}

	// No heartbeat: a queue from a version that did not tag its queues.
	if !s.conf.LegacyCleanup {
		return "", "", nil
	}
	attrs, err := s.queueAttributes(ctx, url)
	if err != nil {
		return "", "", err
	}
	created, perr := strconv.ParseInt(attrs[string(sqstypes.QueueAttributeNameCreatedTimestamp)], 10, 64)
	if perr != nil {
		return "", "", nil
	}
	if age := now.Sub(time.Unix(created, 0)); age > s.conf.LegacyMinAge {
		return attrs[string(sqstypes.QueueAttributeNameQueueArn)], "untagged, created " + age.Truncate(time.Second).String() + " ago", nil
	}
	return "", "", nil
}

// queueAttributes returns the ARN and the creation time of a queue.
func (s *ephemeralSubscriber) queueAttributes(ctx context.Context, url string) (map[string]string, error) {
	out, err := s.sqs.GetQueueAttributes(ctx, &sqs.GetQueueAttributesInput{
		QueueUrl: aws.String(url),
		AttributeNames: []sqstypes.QueueAttributeName{
			sqstypes.QueueAttributeNameQueueArn,
			sqstypes.QueueAttributeNameCreatedTimestamp,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("reading the queue attributes: %w", err)
	}
	return out.Attributes, nil
}

// deleteQueue removes the subscriptions first, so a failure never leaves one pointing to a missing queue. A queue left
// unsubscribed is resubscribed by its owner's heartbeat, or deleted by the next sweep.
func (s *ephemeralSubscriber) deleteQueue(ctx context.Context, name, url string, subArns []string, reason string) {
	if !s.unsubscribeAll(ctx, name, subArns) {
		return
	}
	_, err := s.sqs.DeleteQueue(ctx, &sqs.DeleteQueueInput{QueueUrl: aws.String(url)})
	if err != nil && !isQueueNotExist(err) {
		s.warnf(ctx, "orphan queue cleanup: could not delete queue %s: %s", name, err)
		return
	}
	s.logger.Infof("orphan queue cleanup: deleted queue %s (%s)", name, reason)
}

func (s *ephemeralSubscriber) unsubscribeAll(ctx context.Context, name string, subArns []string) bool {
	for _, subArn := range subArns {
		_, err := s.sns.Unsubscribe(ctx, &sns.UnsubscribeInput{SubscriptionArn: aws.String(subArn)})
		var notFound *snstypes.NotFoundException
		if err != nil && !errors.As(err, &notFound) {
			s.warnf(ctx, "orphan queue cleanup: could not remove subscription %s of queue %s: %s", subArn, name, err)
			return false
		}
	}
	return true
}

func (s *ephemeralSubscriber) listQueues(ctx context.Context) ([]string, error) {
	var urls []string
	input := &sqs.ListQueuesInput{QueueNamePrefix: aws.String(s.prefix), MaxResults: aws.Int32(1000)}
	for {
		out, err := s.sqs.ListQueues(ctx, input)
		if err != nil {
			return nil, err
		}
		urls = append(urls, out.QueueUrls...)
		if out.NextToken == nil {
			return urls, nil
		}
		input.NextToken = out.NextToken
	}
}

// listSubscriptions returns the SQS subscriptions of the topic, by queue ARN.
func (s *ephemeralSubscriber) listSubscriptions(ctx context.Context) (map[string][]string, error) {
	subs := map[string][]string{}
	input := &sns.ListSubscriptionsByTopicInput{TopicArn: aws.String(s.topicArn)}
	for {
		out, err := s.sns.ListSubscriptionsByTopic(ctx, input)
		if err != nil {
			return nil, err
		}
		for _, sub := range out.Subscriptions {
			arn := aws.ToString(sub.SubscriptionArn)
			// A subscription awaiting confirmation has no ARN yet and cannot be removed.
			if aws.ToString(sub.Protocol) != "sqs" || !strings.HasPrefix(arn, "arn:") {
				continue
			}
			endpoint := aws.ToString(sub.Endpoint)
			subs[endpoint] = append(subs[endpoint], arn)
		}
		if out.NextToken == nil {
			return subs, nil
		}
		input.NextToken = out.NextToken
	}
}

// discard deletes an own queue whose subscription failed, ignoring the cancellation of ctx (which may be why it
// failed): with no heartbeat, no sweep would ever claim it.
func (s *ephemeralSubscriber) discard(ctx context.Context, name string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), discardTimeout)
	defer cancel()

	out, err := s.sqs.GetQueueUrl(ctx, &sqs.GetQueueUrlInput{QueueName: aws.String(name)})
	if err == nil {
		_, err = s.sqs.DeleteQueue(ctx, &sqs.DeleteQueueInput{QueueUrl: out.QueueUrl})
	}
	if err != nil && !isQueueNotExist(err) {
		s.logger.Warnf("could not delete queue %s after its subscription failed: %s", name, err)
	}
}

// queueNameOfARN returns the queue name of an SQS queue ARN, such as a subscription endpoint.
func queueNameOfARN(arn string) string {
	return arn[strings.LastIndex(arn, ":")+1:]
}

// queueNameOfURL returns the queue name of an SQS queue URL.
func queueNameOfURL(url string) string {
	return url[strings.LastIndex(url, "/")+1:]
}
