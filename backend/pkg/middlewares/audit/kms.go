package auditpub

import (
	"context"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/middlewares/eventpub"
	lservices "github.com/lamassuiot/lamassuiot/v4/backend/pkg/services"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
)

type KMSAuditEventPublisher struct {
	next     services.KMSService
	auditPub AuditPublisher
}

func NewKMSAuditEventBusPublisher(audit AuditPublisher) lservices.KMSMiddleware {
	return func(next services.KMSService) services.KMSService {
		return &KMSAuditEventPublisher{
			next: next,
			auditPub: AuditPublisher{
				ICloudEventPublisher: eventpub.NewEventPublisherWithSourceMiddleware(audit, models.KMSSource),
			},
		}
	}
}

func (mw KMSAuditEventPublisher) GetCryptoEngineProvider(ctx context.Context) ([]*models.CryptoEngineProvider, error) {
	return mw.next.GetCryptoEngineProvider(ctx)
}

func (mw KMSAuditEventPublisher) GetCryptoPolicy(ctx context.Context) (*models.CryptoPolicy, error) {
	return mw.next.GetCryptoPolicy(ctx)
}

func (mw KMSAuditEventPublisher) GetKeys(ctx context.Context, input services.GetKeysInput) (string, error) {
	return mw.next.GetKeys(ctx, input)
}

func (mw KMSAuditEventPublisher) GetKey(ctx context.Context, input services.GetKeyInput) (*models.Key, error) {
	return mw.next.GetKey(ctx, input)
}

func (mw KMSAuditEventPublisher) GetKeysByPublicKey(ctx context.Context, input services.GetKeysByPublicKeyInput) ([]*models.Key, error) {
	return mw.next.GetKeysByPublicKey(ctx, input)
}

func (mw KMSAuditEventPublisher) GetKeyStats(ctx context.Context, input services.GetKeyStatsInput) (*models.KeyStats, error) {
	return mw.next.GetKeyStats(ctx, input)
}

func (mw KMSAuditEventPublisher) CreateKey(ctx context.Context, input services.CreateKeyInput) (output *models.Key, err error) {
	defer func() {
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, models.EventCreateKMSKey, input, err, output)
	}()

	return mw.next.CreateKey(ctx, input)
}

func (mw KMSAuditEventPublisher) ImportKey(ctx context.Context, input services.ImportKeyInput) (output *models.Key, err error) {
	defer func() {
		input.PrivateKey = nil // Remove private key from audit logs
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, models.EventImportKMSKey, input, err, output)
	}()

	return mw.next.ImportKey(ctx, input)
}

func (mw KMSAuditEventPublisher) UpdateKeyMetadata(ctx context.Context, input services.UpdateKeyMetadataInput) (output *models.Key, err error) {
	defer func() {
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, models.EventUpdateKMSKeyMetadata, input, err, output)
	}()

	return mw.next.UpdateKeyMetadata(ctx, input)
}

func (mw KMSAuditEventPublisher) UpdateKeyAliases(ctx context.Context, input services.UpdateKeyAliasesInput) (output *models.Key, err error) {
	defer func() {
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, models.EventUpdateKMSKeyAliases, input, err, output)
	}()

	return mw.next.UpdateKeyAliases(ctx, input)
}

func (mw KMSAuditEventPublisher) UpdateKeyName(ctx context.Context, input services.UpdateKeyNameInput) (output *models.Key, err error) {
	defer func() {
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, models.EventUpdateKMSKeyName, input, err, output)
	}()

	return mw.next.UpdateKeyName(ctx, input)
}

func (mw KMSAuditEventPublisher) UpdateKeyTags(ctx context.Context, input services.UpdateKeyTagsInput) (output *models.Key, err error) {
	defer func() {
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, models.EventUpdateKMSKeyTags, input, err, output)
	}()

	return mw.next.UpdateKeyTags(ctx, input)
}

func (mw KMSAuditEventPublisher) SignMessage(ctx context.Context, input services.SignMessageInput) (output *models.MessageSignature, err error) {
	defer func() {
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, models.EventSignMessageKMSKey, input, err, output)
	}()

	return mw.next.SignMessage(ctx, input)
}

func (mw KMSAuditEventPublisher) VerifySignature(ctx context.Context, input services.VerifySignInput) (output *models.MessageValidation, err error) {
	defer func() {
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, models.EventVerifySignatureKMSKey, input, err, output)
	}()

	return mw.next.VerifySignature(ctx, input)
}

// cipherAudit is what an Encrypt or Decrypt audit record carries: never the data, the IV, the tag or the AAD (C4 D17).
type cipherAudit struct {
	Identifier string `json:"identifier,omitempty"`
	ObjectID   string `json:"object_id,omitempty"`
	Mode       string `json:"mode,omitempty"`
	Length     int    `json:"length"`
}

func requestedMode(p *kmip.CryptographicParameters) string {
	if p == nil || p.BlockCipherMode == nil {
		return ""
	}
	return p.BlockCipherMode.String()
}

func (mw KMSAuditEventPublisher) EncryptMessage(ctx context.Context, input services.EncryptInput) (output *models.EncryptOutput, err error) {
	defer func() {
		record := cipherAudit{Identifier: input.Identifier, ObjectID: input.ObjectID, Mode: requestedMode(input.Parameters), Length: len(input.Plaintext)}
		var out any
		if output != nil {
			out = cipherAudit{Mode: output.Mode.String(), Length: len(output.Ciphertext)}
		}
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, models.EventEncryptKMSKey, record, err, out)
	}()

	return mw.next.EncryptMessage(ctx, input)
}

func (mw KMSAuditEventPublisher) DecryptMessage(ctx context.Context, input services.DecryptInput) (output *models.DecryptOutput, err error) {
	defer func() {
		record := cipherAudit{Identifier: input.Identifier, ObjectID: input.ObjectID, Mode: requestedMode(input.Parameters), Length: len(input.Ciphertext)}
		var out any
		if output != nil {
			out = cipherAudit{Length: len(output.Plaintext)}
		}
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, models.EventDecryptKMSKey, record, err, out)
	}()

	return mw.next.DecryptMessage(ctx, input)
}

func (mw KMSAuditEventPublisher) ActivateKey(ctx context.Context, input services.KeyActionInput) (output *models.Key, err error) {
	defer func() {
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, models.EventActivateKMSKey, input, err, output)
	}()

	return mw.next.ActivateKey(ctx, input)
}

func (mw KMSAuditEventPublisher) RevokeKey(ctx context.Context, input services.RevokeKeyInput) (output *models.Key, err error) {
	defer func() {
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, models.EventRevokeKMSKey, input, err, output)
	}()

	return mw.next.RevokeKey(ctx, input)
}

func (mw KMSAuditEventPublisher) DestroyKey(ctx context.Context, input services.KeyActionInput) (output *models.Key, err error) {
	defer func() {
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, models.EventDestroyKMSKey, input, err, output)
	}()

	return mw.next.DestroyKey(ctx, input)
}

func (mw KMSAuditEventPublisher) CheckKey(ctx context.Context, input services.CheckKeyInput) (output *services.CheckKeyOutput, err error) {
	defer func() {
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, models.EventCheckKMSKey, input, err, output)
	}()

	return mw.next.CheckKey(ctx, input)
}

func (mw KMSAuditEventPublisher) GetKeyAttributes(ctx context.Context, input services.GetKeyAttributesInput) (output *services.KeyAttributes, err error) {
	return mw.next.GetKeyAttributes(ctx, input)
}

func (mw KMSAuditEventPublisher) GetCryptoProfiles(ctx context.Context, input services.GetCryptoProfilesInput) (string, error) {
	return mw.next.GetCryptoProfiles(ctx, input)
}

func (mw KMSAuditEventPublisher) GetCryptoProfile(ctx context.Context, input services.GetCryptoProfileInput) (*models.CryptoProfile, error) {
	return mw.next.GetCryptoProfile(ctx, input)
}

func (mw KMSAuditEventPublisher) CreateCryptoProfile(ctx context.Context, input services.CreateCryptoProfileInput) (output *models.CryptoProfile, err error) {
	defer func() {
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, models.EventCreateCryptoProfile, input, err, output)
	}()
	return mw.next.CreateCryptoProfile(ctx, input)
}

func (mw KMSAuditEventPublisher) UpdateCryptoProfile(ctx context.Context, input services.UpdateCryptoProfileInput) (output *models.CryptoProfile, err error) {
	defer func() {
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, models.EventUpdateCryptoProfile, input, err, output)
	}()
	return mw.next.UpdateCryptoProfile(ctx, input)
}

func (mw KMSAuditEventPublisher) DeleteCryptoProfile(ctx context.Context, input services.DeleteCryptoProfileInput) (err error) {
	defer func() {
		mw.auditPub.HandleServiceOutputAndPublishAuditRecord(ctx, models.EventDeleteCryptoProfile, input, err, nil)
	}()
	return mw.next.DeleteCryptoProfile(ctx, input)
}
