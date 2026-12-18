package amqp

import (
	"github.com/ThreeDotsLabs/watermill/message"
	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/eventbus"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/engines/eventbus/amqp/config"
	"github.com/sirupsen/logrus"
)

func Register() {
	eventbus.RegisterEventBusEngine("amqp", func(eventBusProvider string, config any, serviceId string, logger *logrus.Entry) (eventbus.EventBusEngine, error) {
		return NewAmqpEngine(config, serviceId, logger)
	})
}

var _ eventbus.EphemeralSubscriberEngine = (*AmqpEngine)(nil)

type AmqpEngine struct {
	logger     *logrus.Entry
	config     config.AMQPConnection
	serviceID  string
	subscriber message.Subscriber
	publisher  message.Publisher
}

func NewAmqpEngine(conf any, serviceId string, logger *logrus.Entry) (eventbus.EventBusEngine, error) {
	localConf, err := cconfig.DecodeStruct[config.AMQPConnection](conf)
	if err != nil {
		logger.Errorf("could not decode AMQP Connection config: %s", err)
		return nil, err
	}
	engine := &AmqpEngine{
		logger:    logger,
		config:    localConf,
		serviceID: serviceId,
	}
	helpers.DebugTypedConfig(logger, "AMQP event bus configured", localConf)
	return engine, nil
}

func (e *AmqpEngine) Subscriber() (message.Subscriber, error) {
	if e.subscriber == nil {
		subscriber, err := NewAMQPSub(e.config, e.serviceID, e.logger)

		if err != nil {
			e.logger.Errorf("could not generate Event Bus Subscriber: %s", err)
			return nil, err
		}
		e.subscriber = subscriber
	}
	return e.subscriber, nil
}

// EphemeralSubscriber returns a new subscriber on every call; it is not cached because each one owns
// its own auto-delete queue.
func (e *AmqpEngine) EphemeralSubscriber() (message.Subscriber, error) {
	subscriber, err := NewAMQPEphemeralSub(e.config, e.serviceID, e.logger)
	if err != nil {
		e.logger.Errorf("could not generate Event Bus Ephemeral Subscriber: %s", err)
		return nil, err
	}
	return subscriber, nil
}

func (e *AmqpEngine) Publisher() (message.Publisher, error) {
	if e.publisher == nil {
		publisher, err := NewAMQPPub(e.config, e.serviceID, e.logger)
		if err != nil {
			e.logger.Errorf("could not generate Event Bus Publisher: %s", err)
			return nil, err
		}
		e.publisher = publisher
	}

	return e.publisher, nil
}
