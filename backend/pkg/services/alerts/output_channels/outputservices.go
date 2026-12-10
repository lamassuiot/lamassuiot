// SPDX-License-Identifier: AGPL-3.0-only

package outputchannels

import (
	"context"
	"fmt"
	"sync"

	cloudevents "github.com/cloudevents/sdk-go/v2"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/sirupsen/logrus"
)

type NotificationSenderService interface {
	SendNotification(logger *logrus.Entry, ctx context.Context, event cloudevents.Event) error
}

var (
	outputServicesBuildersMu sync.RWMutex
	outputServicesBuilders   = make(map[models.ChannelType]func(c models.Channel, smtpServer config.SMTPServer) (NotificationSenderService, error))
)

func RegisterOutputServiceBuilder(name models.ChannelType, builder func(c models.Channel, smtpServer config.SMTPServer) (NotificationSenderService, error)) {
	outputServicesBuildersMu.Lock()
	defer outputServicesBuildersMu.Unlock()

	outputServicesBuilders[name] = builder
}

func GetOutputServiceBuilder(name models.ChannelType) func(c models.Channel, smtpServer config.SMTPServer) (NotificationSenderService, error) {
	outputServicesBuildersMu.RLock()
	defer outputServicesBuildersMu.RUnlock()

	return outputServicesBuilders[name]
}

func GetOutputService(c models.Channel, smtpServer config.SMTPServer) (NotificationSenderService, error) {
	builder := GetOutputServiceBuilder(c.Type)
	if builder == nil {
		return nil, fmt.Errorf("output service %s not found", c.Type)
	}
	return builder(c, smtpServer)
}

func SendNotification(logger *logrus.Entry, ctx context.Context, c models.Channel, smtpServer config.SMTPServer, event cloudevents.Event) error {
	svc, err := GetOutputService(c, smtpServer)
	if err != nil {
		return err
	}
	return svc.SendNotification(logger, ctx, event)
}

func init() {
	RegisterWebhookOutputServiceBuilder()
	RegisterMSTeamsOutputServiceBuilder()
	RegisterSMTPOutputServiceBuilder()
}
