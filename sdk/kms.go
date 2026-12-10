package sdk

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
)

type KMSClient services.KMSService

type httpKMSClient struct {
	restClient
}

func NewHttpKMSClient(client *http.Client, url string) services.KMSService {
	baseURL := url
	return &httpKMSClient{
		httpClient: client,
		baseUrl:    baseURL,
	}
}

func (cli *httpKMSClient) GetCryptoEngineProvider(ctx context.Context) ([]*models.CryptoEngineProvider, error) {
	engine, err := cli.get[[]*models.CryptoEngineProvider](ctx, "/v1/engines", nil, map[int][]error{})
	if err != nil {
		return nil, err
	}

	return engine, nil
}

func (cli *httpKMSClient) GetCryptoPolicy(ctx context.Context) (*models.CryptoPolicy, error) {
	return cli.get[*models.CryptoPolicy](ctx, "/v1/crypto-policy", nil, map[int][]error{})
}

func (cli *httpKMSClient) GetKeys(ctx context.Context, input services.GetKeysInput) (string, error) {
	path := "/v1/keys"
	return cli.iterGet[models.Key, *resources.GetKeysResponse](ctx, path, input.ExhaustiveRun, input.QueryParameters, input.ApplyFunc, map[int][]error{})
}

func (cli *httpKMSClient) GetKey(ctx context.Context, input services.GetKeyInput) (*models.Key, error) {
	response, err := cli.get[models.Key](ctx, "/v1/keys/"+input.Identifier, nil, map[int][]error{
		400: {errs.ErrKeyEngineRequired, errs.ErrKeyAliasAmbiguous, errs.ErrValidateBadRequest},
		404: {errs.ErrKeyNotFound},
	})
	if err != nil {
		return nil, err
	}

	return &response, nil
}

func (cli *httpKMSClient) GetKeysByPublicKey(ctx context.Context, input services.GetKeysByPublicKeyInput) ([]*models.Key, error) {
	if input.PublicKey == nil {
		return nil, errs.ErrValidateBadRequest
	}

	keyPem, err := helpers.PublicKeyToPEM(input.PublicKey)
	if err != nil {
		return nil, errs.ErrValidateBadRequest
	}

	return cli.post[[]*models.Key](ctx, "/v1/keys/lookup", resources.GetKeysByPublicKeyBody{
		PublicKey: base64.StdEncoding.EncodeToString([]byte(keyPem)),
		EngineID:  input.EngineID,
	}, map[int][]error{
		400: {errs.ErrValidateBadRequest},
	})
}

func (cli *httpKMSClient) GetKeyStats(ctx context.Context, input services.GetKeyStatsInput) (*models.KeyStats, error) {
	path := "/v1/stats"

	queryParams := input.QueryParameters
	response, err := cli.get[models.KeyStats](ctx, path, queryParams, map[int][]error{})
	if err != nil {
		return nil, err
	}

	return &response, nil
}

func (cli *httpKMSClient) CreateKey(ctx context.Context, input services.CreateKeyInput) (*models.Key, error) {
	response, err := cli.post[*models.Key](ctx, "/v1/keys", resources.CreateKeyBody{
		Algorithm:       input.Algorithm,
		Size:            input.Size,
		EngineID:        input.EngineID,
		Name:            input.Name,
		Tags:            input.Tags,
		Metadata:        input.Metadata,
		CryptoProfileID: input.CryptoProfileID,
	}, map[int][]error{
		400: {errs.ErrValidateBadRequest, errs.ErrCryptoPolicyViolation},
		409: {errs.ErrKeyNameExists},
	})
	if err != nil {
		return nil, err
	}

	return response, nil
}

func (cli *httpKMSClient) ImportKey(ctx context.Context, input services.ImportKeyInput) (*models.Key, error) {
	keyPem, err := helpers.PrivateKeyToPEM(input.PrivateKey)
	if err != nil {
		return nil, err
	}

	keyB64 := base64.StdEncoding.EncodeToString([]byte(keyPem))

	response, err := cli.post[*models.Key](ctx, "/v1/keys/import", resources.ImportKeyBody{
		PrivateKey:      keyB64,
		EngineID:        input.EngineID,
		Name:            input.Name,
		Tags:            input.Tags,
		Metadata:        input.Metadata,
		CryptoProfileID: input.CryptoProfileID,
	}, map[int][]error{
		400: {errs.ErrValidateBadRequest, errs.ErrCryptoPolicyViolation},
		409: {errs.ErrKeyAlreadyExists, errs.ErrKeyNameExists},
	})
	if err != nil {
		return nil, err
	}

	return response, nil
}

func (cli *httpKMSClient) UpdateKeyMetadata(ctx context.Context, input services.UpdateKeyMetadataInput) (*models.Key, error) {
	response, err := cli.put[*models.Key](ctx, "/v1/keys/"+input.ID+"/metadata", resources.UpdateKeyMetadataBody{
		Patches: input.Patches,
	}, map[int][]error{})
	if err != nil {
		return nil, err
	}

	return response, nil
}

func (cli *httpKMSClient) UpdateKeyAliases(ctx context.Context, input services.UpdateKeyAliasesInput) (*models.Key, error) {
	response, err := cli.put[*models.Key](ctx, "/v1/keys/"+input.ID+"/alias", resources.UpdateKeyAliasesBody{
		Patches: input.Patches,
	}, map[int][]error{
		400: {errs.ErrKeyAliasReservedFormat, errs.ErrKeyAliasAmbiguous, errs.ErrKeyEngineRequired, errs.ErrValidateBadRequest},
		409: {errs.ErrKeyAliasExists},
	})
	if err != nil {
		return nil, err
	}

	return response, nil
}

func (cli *httpKMSClient) UpdateKeyName(ctx context.Context, input services.UpdateKeyNameInput) (*models.Key, error) {
	response, err := cli.put[*models.Key](ctx, "/v1/keys/"+input.ID+"/name", resources.UpdateKeyNameBody{
		Name: input.Name,
	}, map[int][]error{
		400: {errs.ErrKeyAliasAmbiguous, errs.ErrKeyEngineRequired, errs.ErrValidateBadRequest},
		409: {errs.ErrKeyNameExists},
	})
	if err != nil {
		return nil, err
	}

	return response, nil
}

func (cli *httpKMSClient) UpdateKeyTags(ctx context.Context, input services.UpdateKeyTagsInput) (*models.Key, error) {
	response, err := cli.put[*models.Key](ctx, "/v1/keys/"+input.ID+"/tags", resources.UpdateKeyTagsBody{
		Tags: input.Tags,
	}, map[int][]error{})
	if err != nil {
		return nil, err
	}

	return response, nil
}

func (cli *httpKMSClient) SignMessage(ctx context.Context, input services.SignMessageInput) (*models.MessageSignature, error) {
	if input.ObjectID != "" || input.Identifier == "" {
		return nil, fmt.Errorf("%w: REST addresses a key by its identifier", errs.ErrValidateBadRequest)
	}
	response, err := cli.post[*models.MessageSignature](ctx, "/v1/keys/"+input.Identifier+"/sign", resources.SignMessageBody{
		Algorithm:   input.Algorithm,
		Message:     input.Message,
		MessageType: input.MessageType,
	}, map[int][]error{
		400: {errs.ErrValidateBadRequest},
		409: lifecycleErrors,
	})
	if err != nil {
		return nil, err
	}

	return response, nil
}

// cipherErrors are what the encrypt and decrypt endpoints answer besides the lifecycle errors (409).
var cipherErrors = map[int][]error{
	400: {errs.ErrValidateBadRequest, errs.ErrBadCryptographicParameters, errs.ErrFeatureNotSupported, errs.ErrCryptographicFailure},
	404: {errs.ErrKeyNotFound},
	409: lifecycleErrors,
}

// restCipherFields are the mode and padding of a REST cipher body: KMIP names, empty when not given. REST takes
// nothing else of the Cryptographic Parameters.
func restCipherFields(p *kmip.CryptographicParameters) (mode, padding string, err error) {
	if p == nil {
		return "", "", nil
	}
	if p.BlockCipherMode != nil {
		mode = p.BlockCipherMode.String()
	}
	if p.PaddingMethod != nil {
		padding = p.PaddingMethod.String()
	}
	if p.HashingAlgorithm != nil || p.DigitalSignatureAlgorithm != nil || p.CryptographicAlgorithm != nil ||
		p.RandomIV != nil || p.IVLength != nil || p.TagLength != nil || len(p.Other) > 0 {
		return "", "", fmt.Errorf("%w: REST takes the block cipher mode and the padding only", errs.ErrValidateBadRequest)
	}
	return mode, padding, nil
}

func restKey(in services.KeyActionInput) (string, error) {
	if in.Identifier == "" || in.ObjectID != "" {
		return "", fmt.Errorf("%w: REST addresses a key by its identifier", errs.ErrValidateBadRequest)
	}
	return in.Identifier, nil
}

func (cli *httpKMSClient) EncryptMessage(ctx context.Context, input services.EncryptInput) (*models.EncryptOutput, error) {
	id, err := restKey(input.KeyActionInput)
	if err != nil {
		return nil, err
	}
	mode, padding, err := restCipherFields(input.Parameters)
	if err != nil {
		return nil, err
	}
	return cli.post[*models.EncryptOutput](ctx, "/v1/keys/"+url.PathEscape(id)+"/encrypt", resources.EncryptBody{
		Plaintext: input.Plaintext, AAD: input.AAD, Mode: mode, Padding: padding, IV: input.IV,
	}, cipherErrors)
}

func (cli *httpKMSClient) DecryptMessage(ctx context.Context, input services.DecryptInput) (*models.DecryptOutput, error) {
	id, err := restKey(input.KeyActionInput)
	if err != nil {
		return nil, err
	}
	mode, padding, err := restCipherFields(input.Parameters)
	if err != nil {
		return nil, err
	}
	return cli.post[*models.DecryptOutput](ctx, "/v1/keys/"+url.PathEscape(id)+"/decrypt", resources.DecryptBody{
		Ciphertext: input.Ciphertext, IV: input.IV, Tag: input.Tag, AAD: input.AAD, Mode: mode, Padding: padding,
	}, cipherErrors)
}

func (cli *httpKMSClient) VerifySignature(ctx context.Context, input services.VerifySignInput) (*models.MessageValidation, error) {
	if input.ObjectID != "" || input.Identifier == "" {
		return nil, fmt.Errorf("%w: REST addresses a key by its identifier", errs.ErrValidateBadRequest)
	}
	response, err := cli.post[*models.MessageValidation](ctx, "/v1/keys/"+input.Identifier+"/verify", resources.VerifySignBody{
		Algorithm:   input.Algorithm,
		Message:     input.Message,
		Signature:   input.Signature,
		MessageType: input.MessageType,
	}, map[int][]error{
		409: lifecycleErrors,
	})
	if err != nil {
		return nil, err
	}

	return response, nil
}

// lifecycleErrors are the 409 answers of the lifecycle endpoints, of signing and of verification (C3).
var lifecycleErrors = []error{errs.ErrKeyWrongState, errs.ErrKeyDestroyed, errs.ErrKeyInUse, errs.ErrKeyStateChanged,
	errs.ErrKeyUsageNotAllowed, errs.ErrKeyUsageLimitExceeded}

var lifecycleKnownErrors = map[int][]error{
	400: {errs.ErrKeyAliasAmbiguous, errs.ErrKeyEngineRequired, errs.ErrValidateBadRequest},
	404: {errs.ErrKeyNotFound},
	409: lifecycleErrors,
}

// keyPath is the REST path of a lifecycle action on a key: REST addresses keys, not single KMIP objects.
func keyPath(in services.KeyActionInput, action string) (string, error) {
	if in.ObjectID != "" || in.Identifier == "" {
		return "", fmt.Errorf("%w: REST addresses a key by its identifier, not a managed object", errs.ErrValidateBadRequest)
	}
	return "/v1/keys/" + url.PathEscape(in.Identifier) + "/" + action, nil
}

func (cli *httpKMSClient) keyAction(ctx context.Context, in services.KeyActionInput, action string, body any) (*models.Key, error) {
	path, err := keyPath(in, action)
	if err != nil {
		return nil, err
	}
	if body == nil {
		body = struct{}{}
	}
	return cli.post[*models.Key](ctx, path, body, lifecycleKnownErrors)
}

func (cli *httpKMSClient) ActivateKey(ctx context.Context, input services.KeyActionInput) (*models.Key, error) {
	return cli.keyAction(ctx, input, "activate", nil)
}

// RevokeKey deactivates the key for a non-compromise reason and marks it compromised for a compromise one.
func (cli *httpKMSClient) RevokeKey(ctx context.Context, input services.RevokeKeyInput) (*models.Key, error) {
	if input.Reason.IsCompromise() {
		return cli.keyAction(ctx, input.KeyActionInput, "revoke", resources.RevokeKeyBody{
			Reason: input.Reason.String(), Message: input.Message, CompromiseOccurrenceDate: input.CompromiseOccurrenceDate,
		})
	}
	if input.CompromiseOccurrenceDate != nil {
		return nil, fmt.Errorf("%w: a compromise date needs a compromise reason", errs.ErrValidateBadRequest)
	}
	body := resources.DeactivateKeyBody{Message: input.Message}
	if input.Reason != 0 {
		body.Reason = input.Reason.String()
	}
	return cli.keyAction(ctx, input.KeyActionInput, "deactivate", body)
}

func (cli *httpKMSClient) DestroyKey(ctx context.Context, input services.KeyActionInput) (*models.Key, error) {
	return cli.keyAction(ctx, input, "destroy", nil)
}

// CheckKey is a KMIP operation: REST has no endpoint for it.
func (cli *httpKMSClient) CheckKey(ctx context.Context, input services.CheckKeyInput) (*services.CheckKeyOutput, error) {
	return nil, fmt.Errorf("%w: Check is only available over KMIP", errs.ErrValidateBadRequest)
}

func (cli *httpKMSClient) GetKeyAttributes(ctx context.Context, input services.GetKeyAttributesInput) (*services.KeyAttributes, error) {
	path, err := keyPath(input.KeyActionInput, "attributes")
	if err != nil {
		return nil, err
	}
	if len(input.Names) > 0 {
		path += "?" + url.Values{"name": input.Names}.Encode()
	}
	return cli.get[*services.KeyAttributes](ctx, path, nil, lifecycleKnownErrors)
}

var cryptoProfileErrors = map[int][]error{
	400: {errs.ErrInvalidCryptoRule, errs.ErrValidateBadRequest},
	404: {errs.ErrCryptoProfileNotFound},
	409: {errs.ErrCryptoProfileNameExists, errs.ErrCryptoProfileInUse},
}

func (cli *httpKMSClient) GetCryptoProfiles(ctx context.Context, input services.GetCryptoProfilesInput) (string, error) {
	return cli.iterGet[models.CryptoProfile, resources.IterableList[models.CryptoProfile]](ctx, "/v1/crypto-profiles",
		input.ExhaustiveRun, input.QueryParameters, input.ApplyFunc, map[int][]error{})
}

func (cli *httpKMSClient) GetCryptoProfile(ctx context.Context, input services.GetCryptoProfileInput) (*models.CryptoProfile, error) {
	return cli.get[*models.CryptoProfile](ctx, "/v1/crypto-profiles/"+url.PathEscape(input.ID), nil, cryptoProfileErrors)
}

func (cli *httpKMSClient) CreateCryptoProfile(ctx context.Context, input services.CreateCryptoProfileInput) (*models.CryptoProfile, error) {
	return cli.post[*models.CryptoProfile](ctx, "/v1/crypto-profiles", resources.CryptoProfileBody{
		Name: input.Name, Description: input.Description, AllowedAlgorithms: input.AllowedAlgorithms,
	}, cryptoProfileErrors)
}

func (cli *httpKMSClient) UpdateCryptoProfile(ctx context.Context, input services.UpdateCryptoProfileInput) (*models.CryptoProfile, error) {
	return cli.put[*models.CryptoProfile](ctx, "/v1/crypto-profiles/"+url.PathEscape(input.ID), resources.CryptoProfileBody{
		Name: input.Name, Description: input.Description, AllowedAlgorithms: input.AllowedAlgorithms,
	}, cryptoProfileErrors)
}

func (cli *httpKMSClient) DeleteCryptoProfile(ctx context.Context, input services.DeleteCryptoProfileInput) error {
	return cli.delete(ctx, "/v1/crypto-profiles/"+url.PathEscape(input.ID), cryptoProfileErrors)
}
