package eventbus

import (
	"context"
	"errors"
	"testing"

	"github.com/ThreeDotsLabs/watermill/message"
	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	coreeventbus "github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/eventbus"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

type testPublisher struct {
	err      error
	closed   bool
	topic    string
	messages []*message.Message
}

func (p *testPublisher) Publish(topic string, messages ...*message.Message) error {
	p.topic, p.messages = topic, messages
	return p.err
}

func (p *testPublisher) Close() error {
	p.closed = true
	return nil
}

func TestMessageMetadataCarrier(t *testing.T) {
	metadata := message.Metadata{}
	carrier := messageMetadataCarrier{metadata: metadata}
	carrier.Set("trace", "value")
	require.Equal(t, "value", carrier.Get("trace"))
	require.Contains(t, carrier.Keys(), "trace")
}

func TestOtelPublisherDecorator(t *testing.T) {
	underlying := &testPublisher{}
	decorator := &otelPublisherDecorator{pub: underlying}
	require.NoError(t, decorator.Publish("topic"))

	msg := message.NewMessage("id", []byte("body"))
	require.NoError(t, decorator.Publish("topic", msg))
	require.Equal(t, "topic", underlying.topic)
	require.Len(t, underlying.messages, 1)
	require.NotNil(t, msg.Context())

	require.NoError(t, decorator.Close())
	require.True(t, underlying.closed)

	failing := &otelPublisherDecorator{pub: &testPublisher{err: errors.New("publish failed")}}
	require.EqualError(t, failing.Publish("topic", msg), "publish failed")
}

func registerTestEngine(t *testing.T, provider string, engine coreeventbus.EventBusEngine) cconfig.EventBusEngine {
	t.Helper()
	coreeventbus.RegisterEventBusEngine(provider, func(string, any, string, *logrus.Entry) (coreeventbus.EventBusEngine, error) {
		return engine, nil
	})
	t.Cleanup(func() { coreeventbus.UnregisterEventBusEngine(provider) })
	return cconfig.EventBusEngine{Provider: cconfig.EventBusProvider(provider)}
}

func TestEventBusConstructorsUseRegisteredEngine(t *testing.T) {
	logger := logrus.NewEntry(logrus.New())
	conf := registerTestEngine(t, "test-pubsub", &testEngine{})
	subscriber, err := NewEventBusSubscriber(conf, "service", logger)
	require.NoError(t, err)
	require.NotNil(t, subscriber)
	publisher, err := NewEventBusPublisher(conf, "service", logger)
	require.NoError(t, err)
	require.NotNil(t, publisher)

	errorConf := registerTestEngine(t, "test-pubsub-error", &errorEngine{})
	_, err = NewEventBusSubscriber(errorConf, "service", logger)
	require.Error(t, err)
	_, err = NewEventBusPublisher(errorConf, "service", logger)
	require.Error(t, err)

	unknownConf := cconfig.EventBusEngine{Provider: "unregistered"}
	_, err = NewEventBusSubscriber(unknownConf, "service", logger)
	require.EqualError(t, err, `event bus provider "unregistered" is not registered`)
	_, err = NewEventBusPublisher(unknownConf, "service", logger)
	require.EqualError(t, err, `event bus provider "unregistered" is not registered`)
}

// Callers use the returned subscriber or publisher without a nil check, so an
// engine that returns (nil, nil) must surface as an error, not a nil value.
func TestEventBusConstructorsRejectNilFromEngine(t *testing.T) {
	logger := logrus.NewEntry(logrus.New())
	conf := registerTestEngine(t, "test-pubsub-nil", &nilEngine{})

	subscriber, err := NewEventBusSubscriber(conf, "service", logger)
	require.EqualError(t, err, `event bus provider "test-pubsub-nil" returned no subscriber`)
	require.Nil(t, subscriber)
	publisher, err := NewEventBusPublisher(conf, "service", logger)
	require.EqualError(t, err, `event bus provider "test-pubsub-nil" returned no publisher`)
	require.Nil(t, publisher)
}

func TestUnregisterEventBusEngine(t *testing.T) {
	conf := registerTestEngine(t, "test-pubsub-unregister", &testEngine{})
	coreeventbus.UnregisterEventBusEngine("test-pubsub-unregister")

	_, err := NewEventBusPublisher(conf, "service", logrus.NewEntry(logrus.New()))
	require.EqualError(t, err, `event bus provider "test-pubsub-unregister" is not registered`)
}

type testEngine struct{}

func (*testEngine) Subscriber() (message.Subscriber, error) { return &testSubscriber{}, nil }
func (*testEngine) Publisher() (message.Publisher, error)   { return &testPublisher{}, nil }

type testSubscriber struct{}

func (*testSubscriber) Subscribe(context.Context, string) (<-chan *message.Message, error) {
	return nil, nil
}
func (*testSubscriber) Close() error { return nil }

type nilEngine struct{}

func (*nilEngine) Subscriber() (message.Subscriber, error) { return nil, nil }
func (*nilEngine) Publisher() (message.Publisher, error)   { return nil, nil }

type errorEngine struct{}

func (*errorEngine) Subscriber() (message.Subscriber, error) {
	return nil, errors.New("subscriber failed")
}

func (*errorEngine) Publisher() (message.Publisher, error) {
	return nil, errors.New("publisher failed")
}
