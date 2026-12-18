package aws

import (
	"github.com/ThreeDotsLabs/watermill/message"
	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/eventbus"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	laws "github.com/lamassuiot/lamassuiot/v4/shared/aws"
	"github.com/sirupsen/logrus"
)

func Register() {
	eventbus.RegisterEventBusEngine("aws_sqs_sns", func(eventBusProvider string, config any, serviceId string, logger *logrus.Entry) (eventbus.EventBusEngine, error) {
		return NewAWSEngine(config, serviceId, logger)
	})
}

type AwsEngine struct {
	logger     *logrus.Entry
	config     laws.AWSSDKConfig
	serviceID  string
	subscriber message.Subscriber
	publisher  message.Publisher
}

func NewAWSEngine(conf any, serviceId string, logger *logrus.Entry) (eventbus.EventBusEngine, error) {
	localConf, err := cconfig.DecodeStruct[laws.AWSSDKConfig](conf)
	if err != nil {
		logger.Errorf("could not decode AWS event bus config: %s", err)
		return nil, err
	}
	engine := &AwsEngine{
		logger:    logger,
		config:    localConf,
		serviceID: serviceId,
	}
	diagnostics := localConf
	if diagnostics.EndpointURL != "" {
		diagnostics.EndpointURL = cconfig.PasswordMask
	}
	helpers.DebugTypedConfig(logger, "AWS event bus configured", diagnostics)
	return engine, nil
}

func (e *AwsEngine) Subscriber() (message.Subscriber, error) {
	if e.subscriber == nil {
		subscriber, err := NewAwsSqsSub(
			e.config,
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

func (e *AwsEngine) Publisher() (message.Publisher, error) {
	if e.publisher == nil {
		publisher, err := NewAwsSnsPub(
			e.config,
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
