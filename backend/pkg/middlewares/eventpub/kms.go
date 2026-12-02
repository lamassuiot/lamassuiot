package eventpub

import (
	"context"
	"fmt"

	lservices "github.com/lamassuiot/lamassuiot/v4/backend/pkg/services"
	"github.com/lamassuiot/lamassuiot/v4/core"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
)

type KMSEventPublisher struct {
	Next       services.KMSService
	eventMWPub ICloudEventPublisher
}

func NewKMSEventBusPublisher(eventMWPub ICloudEventPublisher) lservices.KMSMiddleware {
	return func(next services.KMSService) services.KMSService {
		return &KMSEventPublisher{
			Next:       next,
			eventMWPub: NewEventPublisherWithSourceMiddleware(eventMWPub, models.KMSSource),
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
			ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, fmt.Sprintf("kms/%s", output.ID))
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
			ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, fmt.Sprintf("kms/%s", output.ID))
			mw.eventMWPub.PublishCloudEvent(ctx, output)
		}
	}()
	return mw.Next.ImportKey(ctx, input)
}

func (mw KMSEventPublisher) UpdateKeyMetadata(ctx context.Context, input services.UpdateKeyMetadataInput) (output *models.Key, err error) {
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, models.EventUpdateKMSKeyMetadata)
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, fmt.Sprintf("kms/%s", input.ID))

	prev, err := mw.GetKey(ctx, services.GetKeyInput{
		Identifier: input.ID,
	})
	if err != nil {
		return nil, fmt.Errorf("mw error: could not get Key %s: %w", input.ID, err)
	}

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
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, fmt.Sprintf("kms/%s", input.ID))

	prev, err := mw.GetKey(ctx, services.GetKeyInput{
		Identifier: input.ID,
	})
	if err != nil {
		return nil, fmt.Errorf("mw error: could not get Key %s: %w", input.ID, err)
	}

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
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, fmt.Sprintf("kms/%s", input.ID))

	prev, err := mw.GetKey(ctx, services.GetKeyInput{
		Identifier: input.ID,
	})
	if err != nil {
		return nil, fmt.Errorf("mw error: could not get Key %s: %w", input.ID, err)
	}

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
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, fmt.Sprintf("kms/%s", input.ID))

	prev, err := mw.GetKey(ctx, services.GetKeyInput{
		Identifier: input.ID,
	})
	if err != nil {
		return nil, fmt.Errorf("mw error: could not get Key %s: %w", input.ID, err)
	}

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

func (mw KMSEventPublisher) SignMessage(ctx context.Context, input services.SignMessageInput) (output *models.MessageSignature, err error) {
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, models.EventSignMessageKMSKey)
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, fmt.Sprintf("kms/%s", input.Identifier))

	defer func() {
		if err == nil {
			mw.eventMWPub.PublishCloudEvent(ctx, output)
		}
	}()
	return mw.Next.SignMessage(ctx, input)
}

func (mw KMSEventPublisher) VerifySignature(ctx context.Context, input services.VerifySignInput) (output *models.MessageValidation, err error) {
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, models.EventVerifySignatureKMSKey)
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, fmt.Sprintf("kms/%s", input.Identifier))

	defer func() {
		if err == nil {
			mw.eventMWPub.PublishCloudEvent(ctx, output)
		}
	}()
	return mw.Next.VerifySignature(ctx, input)
}

// ActivateKey publishes the key after the change, whether REST or KMIP called.
func (mw KMSEventPublisher) ActivateKey(ctx context.Context, input services.KeyActionInput) (output *models.Key, err error) {
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, models.EventActivateKMSKey)
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, "kms/unknown")

	defer func() {
		if err == nil {
			ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, fmt.Sprintf("kms/%s", output.ID))
			mw.eventMWPub.PublishCloudEvent(ctx, output)
		}
	}()
	return mw.Next.ActivateKey(ctx, input)
}

// RevokeKey publishes the key after the change, whether REST or KMIP called.
func (mw KMSEventPublisher) RevokeKey(ctx context.Context, input services.RevokeKeyInput) (output *models.Key, err error) {
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, models.EventRevokeKMSKey)
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, "kms/unknown")

	defer func() {
		if err == nil {
			ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, fmt.Sprintf("kms/%s", output.ID))
			mw.eventMWPub.PublishCloudEvent(ctx, output)
		}
	}()
	return mw.Next.RevokeKey(ctx, input)
}

// DestroyKey publishes the key after the change, whether REST or KMIP called.
func (mw KMSEventPublisher) DestroyKey(ctx context.Context, input services.KeyActionInput) (output *models.Key, err error) {
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, models.EventDestroyKMSKey)
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, "kms/unknown")

	defer func() {
		if err == nil {
			ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, fmt.Sprintf("kms/%s", output.ID))
			mw.eventMWPub.PublishCloudEvent(ctx, output)
		}
	}()
	return mw.Next.DestroyKey(ctx, input)
}

// RestrictKey publishes the key after the change, whether REST or KMIP called.
func (mw KMSEventPublisher) RestrictKey(ctx context.Context, input services.RestrictKeyInput) (output *models.Key, err error) {
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventType, models.EventRestrictKMSKey)
	ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, "kms/unknown")

	defer func() {
		if err == nil {
			ctx = context.WithValue(ctx, core.LamassuContextKeyEventSubject, fmt.Sprintf("kms/%s", output.ID))
			mw.eventMWPub.PublishCloudEvent(ctx, output)
		}
	}()
	return mw.Next.RestrictKey(ctx, input)
}

func (mw KMSEventPublisher) CheckKey(ctx context.Context, input services.CheckKeyInput) (output *services.CheckKeyOutput, err error) {
	return mw.Next.CheckKey(ctx, input)
}

func (mw KMSEventPublisher) GetKeyAttributes(ctx context.Context, input services.GetKeyAttributesInput) (output *services.KeyAttributes, err error) {
	return mw.Next.GetKeyAttributes(ctx, input)
}
