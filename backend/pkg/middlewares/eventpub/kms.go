package eventpub

import (
	"context"
	"fmt"

	lservices "github.com/lamassuiot/lamassuiot/v4/backend/pkg/services"
	"github.com/lamassuiot/lamassuiot/v4/core"
	coreeventpub "github.com/lamassuiot/lamassuiot/v4/core/pkg/eventpub"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
)

type KMSEventPublisher struct {
	Next       services.KMSService
	eventMWPub coreeventpub.ICloudEventPublisher
}

func NewKMSEventBusPublisher(eventMWPub coreeventpub.ICloudEventPublisher) lservices.KMSMiddleware {
	return func(next services.KMSService) services.KMSService {
		return &KMSEventPublisher{
			Next:       next,
			eventMWPub: coreeventpub.NewEventPublisherWithSourceMiddleware(eventMWPub, models.KMSSource),
		}
	}
}

func (mw KMSEventPublisher) GetCryptoEngineProvider(ctx context.Context) ([]*models.CryptoEngineProvider, error) {
	return mw.Next.GetCryptoEngineProvider(ctx)
}

func (mw KMSEventPublisher) GetKeys(ctx context.Context, input services.GetKeysInput) (string, error) {
	return mw.Next.GetKeys(ctx, input)
}

func (mw KMSEventPublisher) GetKey(ctx context.Context, input services.GetKeyInput) (*models.Key, error) {
	return mw.Next.GetKey(ctx, input)
}

func (mw KMSEventPublisher) GetKeysByPublicKey(ctx context.Context, input services.GetKeysByPublicKeyInput) ([]*models.Key, error) {
	return mw.Next.GetKeysByPublicKey(ctx, input)
}

func (mw KMSEventPublisher) GetKeyStats(ctx context.Context, input services.GetKeyStatsInput) (*models.KeyStats, error) {
	return mw.Next.GetKeyStats(ctx, input)
}

func (mw KMSEventPublisher) CreateKey(ctx context.Context, input services.CreateKeyInput) (output *models.Key, err error) {
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, models.EventCreateKMSKey)
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, "kms/unknown")

	defer func() {
		if err == nil {
			ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, models.KMSKeySubject(output.ID))
			mw.eventMWPub.PublishCloudEvent(ctx, output)
		}
	}()

	return mw.Next.CreateKey(ctx, input)
}

func (mw KMSEventPublisher) ImportKey(ctx context.Context, input services.ImportKeyInput) (output *models.Key, err error) {
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, models.EventImportKMSKey)
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, "kms/unknown")

	defer func() {
		if err == nil {
			ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, models.KMSKeySubject(output.ID))
			mw.eventMWPub.PublishCloudEvent(ctx, output)
		}
	}()
	return mw.Next.ImportKey(ctx, input)
}

func (mw KMSEventPublisher) UpdateKeyMetadata(ctx context.Context, input services.UpdateKeyMetadataInput) (output *models.Key, err error) {
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, models.EventUpdateKMSKeyMetadata)

	prev, err := mw.GetKey(ctx, services.GetKeyInput{
		Identifier: input.ID,
	})
	if err != nil {
		return nil, fmt.Errorf("mw error: could not get Key %s: %w", input.ID, err)
	}
	// input.ID may be an alias or the engine key name; name the key by its UUID.
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, models.KMSKeySubject(prev.ID))

	defer func() {
		if err == nil {
			mw.eventMWPub.PublishCloudEvent(ctx, models.UpdateModel[models.Key]{
				Updated:  *output,
				Previous: *prev,
			})
		}
	}()
	return mw.Next.UpdateKeyMetadata(ctx, input)
}

func (mw KMSEventPublisher) UpdateKeyAliases(ctx context.Context, input services.UpdateKeyAliasesInput) (output *models.Key, err error) {
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, models.EventUpdateKMSKeyAliases)

	prev, err := mw.GetKey(ctx, services.GetKeyInput{
		Identifier: input.ID,
	})
	if err != nil {
		return nil, fmt.Errorf("mw error: could not get Key %s: %w", input.ID, err)
	}
	// input.ID may be an alias or the engine key name; name the key by its UUID.
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, models.KMSKeySubject(prev.ID))

	defer func() {
		if err == nil {
			mw.eventMWPub.PublishCloudEvent(ctx, models.UpdateModel[models.Key]{
				Updated:  *output,
				Previous: *prev,
			})
		}
	}()
	return mw.Next.UpdateKeyAliases(ctx, input)
}

func (mw KMSEventPublisher) UpdateKeyName(ctx context.Context, input services.UpdateKeyNameInput) (output *models.Key, err error) {
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, models.EventUpdateKMSKeyName)

	prev, err := mw.GetKey(ctx, services.GetKeyInput{
		Identifier: input.ID,
	})
	if err != nil {
		return nil, fmt.Errorf("mw error: could not get Key %s: %w", input.ID, err)
	}
	// input.ID may be an alias or the engine key name; name the key by its UUID.
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, models.KMSKeySubject(prev.ID))

	defer func() {
		if err == nil {
			mw.eventMWPub.PublishCloudEvent(ctx, models.UpdateModel[models.Key]{
				Updated:  *output,
				Previous: *prev,
			})
		}
	}()
	return mw.Next.UpdateKeyName(ctx, input)
}

func (mw KMSEventPublisher) UpdateKeyTags(ctx context.Context, input services.UpdateKeyTagsInput) (output *models.Key, err error) {
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, models.EventUpdateKMSKeyTags)

	prev, err := mw.GetKey(ctx, services.GetKeyInput{
		Identifier: input.ID,
	})
	if err != nil {
		return nil, fmt.Errorf("mw error: could not get Key %s: %w", input.ID, err)
	}
	// input.ID may be an alias or the engine key name; name the key by its UUID.
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, models.KMSKeySubject(prev.ID))

	defer func() {
		if err == nil {
			mw.eventMWPub.PublishCloudEvent(ctx, models.UpdateModel[models.Key]{
				Updated:  *output,
				Previous: *prev,
			})
		}
	}()
	return mw.Next.UpdateKeyTags(ctx, input)
}

func (mw KMSEventPublisher) DeleteKeyByID(ctx context.Context, input services.GetKeyInput) (err error) {
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, models.EventDeleteKMSKey)
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, models.KMSKeySubject(input.Identifier))

	defer func() {
		if err == nil {
			mw.eventMWPub.PublishCloudEvent(ctx, input)
		}
	}()
	return mw.Next.DeleteKeyByID(ctx, input)
}

func (mw KMSEventPublisher) SignMessage(ctx context.Context, input services.SignMessageInput) (output *models.MessageSignature, err error) {
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, models.EventSignMessageKMSKey)
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, models.KMSKeySubject(input.Identifier))

	defer func() {
		if err == nil {
			mw.eventMWPub.PublishCloudEvent(ctx, output)
		}
	}()
	return mw.Next.SignMessage(ctx, input)
}

func (mw KMSEventPublisher) VerifySignature(ctx context.Context, input services.VerifySignInput) (output *models.MessageValidation, err error) {
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, models.EventVerifySignatureKMSKey)
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, models.KMSKeySubject(input.Identifier))

	defer func() {
		if err == nil {
			mw.eventMWPub.PublishCloudEvent(ctx, output)
		}
	}()
	return mw.Next.VerifySignature(ctx, input)
}
