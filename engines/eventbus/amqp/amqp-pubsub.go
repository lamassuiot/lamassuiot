// SPDX-License-Identifier: AGPL-3.0-only

package amqp

import (
	"crypto/tls"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/ThreeDotsLabs/watermill-amqp/v2/pkg/amqp"
	"github.com/ThreeDotsLabs/watermill/message"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/eventbus"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/engines/eventbus/amqp/config"
	amqp091 "github.com/rabbitmq/amqp091-go"
	"github.com/sirupsen/logrus"
)

func amqpConfig(conf config.AMQPConnection, serviceID string, logger *logrus.Entry) (*amqp.Config, error) {
	userPassUrlPrefix := ""
	if conf.BasicAuth.Enabled {
		logger.Debugf("basic auth enabled")
		userPassUrlPrefix = fmt.Sprintf("%s:%s@", url.PathEscape(conf.BasicAuth.Username), url.PathEscape(string(conf.BasicAuth.Password)))
	}

	amqpURL := fmt.Sprintf("%s://%s%s:%d", conf.Protocol, userPassUrlPrefix, conf.Hostname, conf.Port)

	amqpConfig := amqp.NewDurablePubSubConfig(amqpURL, amqp.GenerateQueueNameTopicNameWithSuffix(serviceID))

	amqpTlsConfig := tls.Config{}
	certPool := chelpers.LoadSystemCACertPoolWithExtraCAsFromFiles([]string{conf.CACertificateFile})
	amqpTlsConfig.RootCAs = certPool

	if conf.InsecureSkipVerify {
		logger.Debugf("tls InsecureSkipVerify set")
		amqpTlsConfig.InsecureSkipVerify = true
	}

	if conf.ClientTLSAuth.Enabled {
		logger.Debugf("tls loading mTLS client auth")
		clientTLSCerts, err := tls.LoadX509KeyPair(conf.ClientTLSAuth.CertFile, conf.ClientTLSAuth.KeyFile)
		if err != nil {
			logger.Errorf("could not load AMQP client TLS certificate or key: %s", err)
			return nil, err
		}

		amqpTlsConfig.Certificates = append(amqpTlsConfig.Certificates, clientTLSCerts)
	}

	amqpConfig.Connection.TLSConfig = &amqpTlsConfig
	amqpConfig.Exchange = amqp.ExchangeConfig{
		GenerateName: func(topic string) string {
			if conf.Exchange != "" {
				return conf.Exchange
			} else {
				return "lamassu-events"
			}
		},
		Type:    "topic",
		Durable: true,
	}

	// amqpConfig.Queue = amqp.QueueConfig{
	// 	GenerateName: func(topic string) string {
	// 		return serviceID
	// 	},
	// 	Durable: true,
	// }

	amqpConfig.QueueBind = amqp.QueueBindConfig{
		GenerateRoutingKey: func(topic string) string {
			suf := fmt.Sprintf("_%s", serviceID)
			if strings.Contains(topic, suf) {
				return strings.ReplaceAll(topic, suf, "")
			}
			return topic
		},
	}

	amqpConfig.Publish = amqp.PublishConfig{
		GenerateRoutingKey: func(topic string) string {
			return topic
		},
	}

	return &amqpConfig, nil
}

func NewAMQPPub(conf config.AMQPConnection, serviceID string, logger *logrus.Entry) (message.Publisher, error) {
	amqpConfig, err := amqpConfig(conf, serviceID, logger)
	if err != nil {
		return nil, err
	}

	lEventBusPub := eventbus.NewLoggerAdapter(logger.WithField("subsystem-provider", "AMQP - Publisher"))

	publisher, err := amqp.NewPublisher(*amqpConfig, lEventBusPub)
	if err != nil {
		return nil, fmt.Errorf("could not create publisher: %s", err)
	}

	return publisher, nil
}

// ephemeralQueueExpiry is how long an unused ephemeral queue survives before the broker drops it.
const ephemeralQueueExpiry = time.Hour

// NewAMQPEphemeralSub builds a subscriber whose queue is removed by the broker once its consumer is
// gone, for per-process subscribers (the SSE fan-out) whose serviceID is never reused.
//
// The queue is Durable + AutoDelete + x-expires, and deliberately not Exclusive:
//   - Not Exclusive: after an AMQP reconnection watermill re-declares the same queue name, and an
//     exclusive queue still held by the old connection (not yet detected as dead by the broker) makes
//     that declaration fail with RESOURCE_LOCKED.
//   - Still Durable: a non-durable, non-exclusive queue is the RabbitMQ deprecated feature
//     transient_nonexcl_queues, and a broker that denies deprecated features would refuse the
//     declaration, so the Device Manager would not start.
//   - AutoDelete removes the queue when its last consumer goes away, including when the broker detects
//     a dead connection.
//   - x-expires (1 h) only covers queues that never had a consumer or were recreated by a broker
//     restart.
func NewAMQPEphemeralSub(conf config.AMQPConnection, serviceID string, logger *logrus.Entry) (message.Subscriber, error) {
	amqpConfig, err := amqpConfig(conf, serviceID, logger)
	if err != nil {
		return nil, err
	}

	amqpConfig.Queue.AutoDelete = true
	amqpConfig.Queue.Arguments = amqp091.Table{"x-expires": int64(ephemeralQueueExpiry / time.Millisecond)}

	lEventBusSub := eventbus.NewLoggerAdapter(logger.WithField("subsystem-provider", "AMQP - Ephemeral Subscriber"))
	subscriber, err := amqp.NewSubscriber(*amqpConfig, lEventBusSub)
	if err != nil {
		return nil, fmt.Errorf("could not create ephemeral subscriber: %s", err)
	}

	return subscriber, nil
}

func NewAMQPSub(conf config.AMQPConnection, serviceID string, logger *logrus.Entry) (message.Subscriber, error) {
	amqpConfig, err := amqpConfig(conf, serviceID, logger)
	if err != nil {
		return nil, err
	}

	lEventBusSub := eventbus.NewLoggerAdapter(logger.WithField("subsystem-provider", "AMQP - Subscriber"))
	subscriber, err := amqp.NewSubscriber(
		// This config is based on this example: https://www.rabbitmq.com/tutorials/tutorial-two-go.html
		// It works as a simple queue.
		//
		// If you want to implement a Pub/Sub style service instead, check
		// https://watermill.io/pubsubs/amqp/#amqp-consumer-groups
		*amqpConfig,
		lEventBusSub,
	)
	if err != nil {
		return nil, fmt.Errorf("could not create subscriber: %s", err)
	}

	return subscriber, nil

}
