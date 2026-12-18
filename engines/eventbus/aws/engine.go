package aws

import (
	"fmt"
	"strconv"
	"time"

	wsqs "github.com/ThreeDotsLabs/watermill-aws/sqs"
	"github.com/ThreeDotsLabs/watermill/message"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/eventbus"
	awsconfig "github.com/lamassuiot/lamassuiot/v4/engines/eventbus/aws/config"
	"github.com/sirupsen/logrus"
)

var _ eventbus.EphemeralSubscriberEngine = (*AwsEngine)(nil)

func Register() {
	eventbus.RegisterEventBusEngine("aws_sqs_sns", func(eventBusProvider string, config any, serviceId string, logger *logrus.Entry) (eventbus.EventBusEngine, error) {
		return NewAWSEngine(config, serviceId, logger)
	})
}

type AwsEngine struct {
	logger     *logrus.Entry
	config     awsconfig.AWSEventBus
	serviceID  string
	subscriber message.Subscriber
	publisher  message.Publisher
}

func NewAWSEngine(conf any, serviceId string, logger *logrus.Entry) (eventbus.EventBusEngine, error) {
	localConf, err := cconfig.DecodeStruct[awsconfig.AWSEventBus](conf)
	if err != nil {
		logger.Errorf("could not decode AWS event bus config: %s", err)
		return nil, err
	}
	// Validate at startup; the error names the setting relative to this block, which the caller prefixes.
	localConf.EphemeralQueues, err = localConf.EphemeralQueues.Effective()
	if err != nil {
		err = fmt.Errorf("invalid AWS event bus config: %w", err)
		logger.Errorf("%s", err)
		return nil, err
	}
	return &AwsEngine{
		logger:    logger,
		config:    localConf,
		serviceID: serviceId,
	}, nil
}

func (e *AwsEngine) Subscriber() (message.Subscriber, error) {
	if e.subscriber == nil {
		subscriber, err := NewAwsSqsSub(
			e.config.AWSSDKConfig,
			e.serviceID,
			e.logger,
		)
		if err != nil {
			e.logger.Errorf("could not generate Event Bus Subscriber: %s", err)
			return nil, err
		}

		e.subscriber = subscriber
	}
	return e.subscriber, nil
}

// EphemeralSubscriber returns a new subscriber on every call, each with its own queue (see ephemeralSubscriber).
func (e *AwsEngine) EphemeralSubscriber() (message.Subscriber, error) {
	conf := e.config.EphemeralQueues
	sqsConf := wsqs.SubscriberConfig{
		QueueConfigAttributes: wsqs.QueueConfigAttributes{
			MessageRetentionPeriod: strconv.FormatInt(int64(conf.MessageRetention/time.Second), 10),
		},
		// The default resolver caches URLs, so a deleted queue would never be created again.
		QueueUrlResolver: wsqs.NewGetQueueUrlByNameUrlResolver(wsqs.GetQueueUrlByNameUrlResolverConfig{DoNotCacheQueues: true}),
	}

	inner, topicArn, awsConf, err := newAwsSqsSub(e.config.AWSSDKConfig, e.serviceID, e.logger, sqsConf)
	if err != nil {
		e.logger.Errorf("could not generate Event Bus Ephemeral Subscriber: %s", err)
		return nil, err
	}

	e.logger.Infof("ephemeral queues: retention %s, heartbeat every %s, orphaned after %s, swept every %s; an orphan queue lives at most %s",
		conf.MessageRetention, conf.HeartbeatInterval, conf.HeartbeatTimeout, conf.SweepInterval, conf.MaxOrphanLifetime())
	if conf.LegacyCleanup {
		e.logger.Warnf("ephemeral_queues.legacy_cleanup is on: untagged queues older than %s are deleted, including the live queue of any process still running a version without heartbeats; turn it off again once the old queues are gone",
			conf.LegacyMinAge)
	}

	return newEphemeralSubscriber(inner, e.serviceID, conf, ephemeralDeps{
		sqs:      sqs.NewFromConfig(*awsConf),
		sns:      sns.NewFromConfig(*awsConf),
		topicArn: topicArn,
		now:      time.Now,
	}, e.logger), nil
}

func (e *AwsEngine) Publisher() (message.Publisher, error) {
	if e.publisher == nil {
		publisher, err := NewAwsSnsPub(
			e.config.AWSSDKConfig,
			e.logger,
		)
		if err != nil {
			e.logger.Errorf("could not generate Event Bus Publisher: %s", err)
			return nil, err
		}

		e.publisher = publisher
	}

	return e.publisher, nil
}
