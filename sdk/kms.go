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
		Algorithm: input.Algorithm,
		Size:      input.Size,
		EngineID:  input.EngineID,
		Name:      input.Name,
		Tags:      input.Tags,
		Metadata:  input.Metadata,
	}, map[int][]error{
		400: {errs.ErrValidateBadRequest},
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
		PrivateKey: keyB64,
		EngineID:   input.EngineID,
		Name:       input.Name,
		Tags:       input.Tags,
		Metadata:   input.Metadata,
	}, map[int][]error{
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
	response, err := cli.post[*models.MessageSignature](ctx, "/v1/keys/"+input.Identifier+"/sign", resources.SignMessageBody{
		Algorithm:   input.Algorithm,
		Message:     input.Message,
		MessageType: input.MessageType,
		Usage:       usageName(input.Usage),
	}, map[int][]error{
		400: {errs.ErrValidateBadRequest},
		409: lifecycleErrors,
	})
	if err != nil {
		return nil, err
	}

	return response, nil
}

func (cli *httpKMSClient) VerifySignature(ctx context.Context, input services.VerifySignInput) (*models.MessageValidation, error) {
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

func usageName(u kmip.UsageMask) string {
	if u == 0 {
		return ""
	}
	if names := u.Names(); len(names) == 1 {
		return names[0]
	}
	return fmt.Sprintf("0x%x", uint32(u)) // the server rejects it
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

func (cli *httpKMSClient) RestrictKey(ctx context.Context, input services.RestrictKeyInput) (*models.Key, error) {
	return cli.keyAction(ctx, input.KeyActionInput, "restrict", resources.RestrictKeyBody{Keep: input.Keep.Names()})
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
