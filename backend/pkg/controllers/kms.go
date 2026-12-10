package controllers

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
)

type kmsHttpRoutes struct {
	svc services.KMSService
}

func NewKMSHttpRoutes(svc services.KMSService) *kmsHttpRoutes {
	return &kmsHttpRoutes{
		svc: svc,
	}
}

func (r *kmsHttpRoutes) handleError(ctx *gin.Context, err error) {
	switch {
	case errors.Is(err, errs.ErrKeyNotFound):
		ctx.JSON(404, gin.H{"err": err.Error()})
	case errors.Is(err, errs.ErrKeyEngineRequired), errors.Is(err, errs.ErrKeyAliasAmbiguous), errors.Is(err, errs.ErrKeyAliasReservedFormat), errors.Is(err, errs.ErrValidateBadRequest),
		errors.Is(err, errs.ErrCryptoPolicyViolation):
		ctx.JSON(400, gin.H{"err": err.Error()})
	case errors.Is(err, errs.ErrKeyInUse), errors.Is(err, errs.ErrKeyAlreadyExists), errors.Is(err, errs.ErrKeyNameExists), errors.Is(err, errs.ErrKeyAliasExists),
		errors.Is(err, errs.ErrKeyWrongState), errors.Is(err, errs.ErrKeyDestroyed), errors.Is(err, errs.ErrKeyUsageNotAllowed),
		errors.Is(err, errs.ErrKeyUsageLimitExceeded), errors.Is(err, errs.ErrKeyStateChanged):
		ctx.JSON(409, gin.H{"err": err.Error()})
	case errors.Is(err, errs.ErrBadCryptographicParameters):
		ctx.JSON(400, gin.H{"err": errs.ErrBadCryptographicParameters.Error()})
	case errors.Is(err, errs.ErrFeatureNotSupported):
		ctx.JSON(400, gin.H{"err": errs.ErrFeatureNotSupported.Error()})
	case errors.Is(err, errs.ErrCryptographicFailure):
		// fixed text: a decryption failure never says which part did not authenticate
		ctx.JSON(400, gin.H{"err": errs.ErrCryptographicFailure.Error()})
	default:
		ctx.JSON(500, gin.H{"err": err.Error()})
	}
}

func (r *kmsHttpRoutes) GetCryptoEngineProvider(ctx *gin.Context) {
	engine, err := r.svc.GetCryptoEngineProvider(ctx.Request.Context())
	if err != nil {
		switch err {
		default:
			ctx.JSON(500, gin.H{"err": err.Error()})
		}

		return
	}

	ctx.JSON(200, engine)
}

func (r *kmsHttpRoutes) GetCryptoPolicy(ctx *gin.Context) {
	policy, err := r.svc.GetCryptoPolicy(ctx.Request.Context())
	if err != nil {
		ctx.JSON(500, gin.H{"err": err.Error()})
		return
	}
	ctx.JSON(200, policy)
}

func (r *kmsHttpRoutes) GetKeys(ctx *gin.Context) {
	queryParams, err := FilterQuery(ctx.Request, resources.KMSFilterableFields)
	if err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}

	keys := []models.Key{}

	nextBookmark, err := r.svc.GetKeys(ctx.Request.Context(), services.GetKeysInput{
		ListInput: resources.ListInput[models.Key]{
			QueryParameters: queryParams,
			ExhaustiveRun:   false,
			ApplyFunc: func(key models.Key) {
				keys = append(keys, key)
			},
		},
	})
	if err != nil {
		switch err {
		default:
			ctx.JSON(500, gin.H{"err": err.Error()})
		}

		return
	}

	ctx.JSON(200, resources.GetKeysResponse{
		IterableList: resources.IterableList[models.Key]{
			NextBookmark: nextBookmark,
			List:         keys,
		},
	})

}

func (r *kmsHttpRoutes) GetKeyByID(ctx *gin.Context) {
	type uriParams struct {
		ID string `uri:"id" binding:"required"`
	}

	var params uriParams
	if err := ctx.ShouldBindUri(&params); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}

	key, err := r.svc.GetKey(ctx.Request.Context(), services.GetKeyInput{
		Identifier: params.ID,
	})

	if err != nil {
		r.handleError(ctx, err)

		return
	}

	ctx.JSON(200, key)
}

func (r *kmsHttpRoutes) GetKeysByPublicKey(ctx *gin.Context) {
	var requestBody resources.GetKeysByPublicKeyBody
	if err := ctx.BindJSON(&requestBody); err != nil {
		ctx.JSON(400, gin.H{"err": errs.ErrValidateBadRequest.Error()})
		return
	}

	decodedKey, err := base64.StdEncoding.DecodeString(requestBody.PublicKey)
	if err != nil {
		ctx.JSON(400, gin.H{"err": errs.ErrValidateBadRequest.Error()})
		return
	}

	pubKey, err := helpers.ParsePublicKey(decodedKey)
	if err != nil {
		ctx.JSON(400, gin.H{"err": errs.ErrValidateBadRequest.Error()})
		return
	}

	keys, err := r.svc.GetKeysByPublicKey(ctx.Request.Context(), services.GetKeysByPublicKeyInput{
		PublicKey: pubKey,
		EngineID:  requestBody.EngineID,
	})
	if err != nil {
		r.handleError(ctx, err)
		return
	}

	ctx.JSON(200, keys)
}

func (r *kmsHttpRoutes) CreateKey(ctx *gin.Context) {
	var requestBody resources.CreateKeyBody
	if err := ctx.BindJSON(&requestBody); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}

	if requestBody.Name == "" {
		ctx.JSON(400, gin.H{"err": errs.ErrValidateBadRequest.Error()})
		return
	}
	key, err := r.svc.CreateKey(ctx.Request.Context(), services.CreateKeyInput{
		Algorithm:       requestBody.Algorithm,
		Size:            requestBody.Size,
		EngineID:        requestBody.EngineID,
		Name:            requestBody.Name,
		Tags:            requestBody.Tags,
		Metadata:        requestBody.Metadata,
		CryptoProfileID: requestBody.CryptoProfileID,
	})

	if err != nil {
		r.handleError(ctx, err)
		return
	}

	ctx.JSON(201, key)
}

func (r *kmsHttpRoutes) ImportKey(ctx *gin.Context) {
	var requestBody resources.ImportKeyBody
	if err := ctx.BindJSON(&requestBody); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}

	decodedKey, err := base64.StdEncoding.DecodeString(requestBody.PrivateKey)
	if err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}
	if len(decodedKey) == 0 {
		ctx.JSON(400, gin.H{"err": "private key is required"})
		return
	}

	privKey, err := helpers.ParsePrivateKey(decodedKey)
	if err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}

	key, err := r.svc.ImportKey(ctx.Request.Context(), services.ImportKeyInput{
		PrivateKey:      privKey,
		EngineID:        requestBody.EngineID,
		Name:            requestBody.Name,
		Tags:            requestBody.Tags,
		Metadata:        requestBody.Metadata,
		CryptoProfileID: requestBody.CryptoProfileID,
	})

	if err != nil {
		r.handleError(ctx, err)
		return
	}

	ctx.JSON(201, key)
}

func (r *kmsHttpRoutes) UpdateKeyAliases(ctx *gin.Context) {
	type uriParams struct {
		ID string `uri:"id" binding:"required"`
	}

	var params uriParams
	if err := ctx.ShouldBindUri(&params); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}

	var requestBody resources.UpdateKeyMetadataBody
	if err := ctx.BindJSON(&requestBody); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}

	key, err := r.svc.UpdateKeyAliases(ctx.Request.Context(), services.UpdateKeyAliasesInput{
		ID:      params.ID,
		Patches: requestBody.Patches,
	})

	if err != nil {
		r.handleError(ctx, err)
		return
	}

	ctx.JSON(200, key)
}

func (r *kmsHttpRoutes) UpdateKeyMetadata(ctx *gin.Context) {
	type uriParams struct {
		ID string `uri:"id" binding:"required"`
	}

	var params uriParams
	if err := ctx.ShouldBindUri(&params); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}

	var requestBody resources.UpdateKeyMetadataBody
	if err := ctx.BindJSON(&requestBody); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}

	key, err := r.svc.UpdateKeyMetadata(ctx.Request.Context(), services.UpdateKeyMetadataInput{
		ID:      params.ID,
		Patches: requestBody.Patches,
	})

	if err != nil {
		r.handleError(ctx, err)
		return
	}

	ctx.JSON(200, key)
}

func (r *kmsHttpRoutes) UpdateKeyName(ctx *gin.Context) {
	type uriParams struct {
		ID string `uri:"id" binding:"required"`
	}

	var params uriParams
	if err := ctx.ShouldBindUri(&params); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}

	var requestBody resources.UpdateKeyNameBody
	if err := ctx.BindJSON(&requestBody); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}

	key, err := r.svc.UpdateKeyName(ctx.Request.Context(), services.UpdateKeyNameInput{
		ID:   params.ID,
		Name: requestBody.Name,
	})
	if err != nil {
		r.handleError(ctx, err)
		return
	}

	ctx.JSON(200, key)
}

func (r *kmsHttpRoutes) UpdateKeyTags(ctx *gin.Context) {
	type uriParams struct {
		ID string `uri:"id" binding:"required"`
	}

	var params uriParams
	if err := ctx.ShouldBindUri(&params); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}

	var requestBody resources.UpdateKeyTagsBody
	if err := ctx.BindJSON(&requestBody); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}

	key, err := r.svc.UpdateKeyTags(ctx.Request.Context(), services.UpdateKeyTagsInput{
		ID:   params.ID,
		Tags: requestBody.Tags,
	})

	if err != nil {
		r.handleError(ctx, err)
		return
	}

	ctx.JSON(200, key)
}

func (r *kmsHttpRoutes) SignMessage(ctx *gin.Context) {
	type uriParams struct {
		ID string `uri:"id" binding:"required"`
	}

	var params uriParams
	if err := ctx.ShouldBindUri(&params); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}

	var requestBody resources.SignMessageBody
	if err := ctx.BindJSON(&requestBody); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}
	signature, err := r.svc.SignMessage(ctx.Request.Context(), services.SignMessageInput{
		Identifier:  params.ID,
		Algorithm:   requestBody.Algorithm,
		Message:     requestBody.Message,
		MessageType: requestBody.MessageType,
	})
	if err != nil {
		r.handleError(ctx, err)
		return
	}
	ctx.JSON(200, signature)
}

// maxCipherPayload caps the plaintext and ciphertext of the REST encrypt and decrypt (C4 D18): the KMS protects keys
// and small payloads (envelope encryption), not bulk data. maxCipherBody bounds the whole JSON body before it is
// decoded: the payload in base64 plus room for the AAD, IV, tag and field names.
const (
	maxCipherPayload = 64 * 1024
	maxCipherBody    = 4 * maxCipherPayload
)

// cipherParameters turns the mode and padding of a REST body (KMIP names) into Cryptographic Parameters, nil when
// neither is given.
func cipherParameters(mode, padding string) (*kmip.CryptographicParameters, error) {
	if mode == "" && padding == "" {
		return nil, nil
	}
	p := &kmip.CryptographicParameters{}
	if mode != "" {
		m, err := kmip.ParseBlockCipherMode(mode)
		if err != nil {
			return nil, err
		}
		p.BlockCipherMode = &m
	}
	if padding != "" {
		pm, err := kmip.ParsePaddingMethod(padding)
		if err != nil || (pm != kmip.PaddingNone && pm != kmip.PaddingPKCS5) {
			return nil, fmt.Errorf("unknown or unsupported padding %q", padding)
		}
		p.PaddingMethod = &pm
	}
	return p, nil
}

// writeBindError answers 413 for a body over maxCipherBody and 400 for any other body that does not bind.
func writeBindError(ctx *gin.Context, err error) {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		ctx.JSON(http.StatusRequestEntityTooLarge, gin.H{"err": fmt.Sprintf("request body larger than %d bytes", maxCipherBody)})
		return
	}
	ctx.JSON(http.StatusBadRequest, gin.H{"err": errs.ErrValidateBadRequest.Error()})
}

func (r *kmsHttpRoutes) EncryptMessage(ctx *gin.Context) {
	type uriParams struct {
		ID string `uri:"id" binding:"required"`
	}
	var params uriParams
	if err := ctx.ShouldBindUri(&params); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}
	ctx.Request.Body = http.MaxBytesReader(ctx.Writer, ctx.Request.Body, maxCipherBody)
	var body resources.EncryptBody
	if err := ctx.ShouldBindJSON(&body); err != nil {
		writeBindError(ctx, err)
		return
	}
	if len(body.Plaintext) > maxCipherPayload {
		ctx.JSON(400, gin.H{"err": fmt.Sprintf("plaintext is larger than %d bytes", maxCipherPayload)})
		return
	}
	cp, err := cipherParameters(body.Mode, body.Padding)
	if err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}
	out, err := r.svc.EncryptMessage(ctx.Request.Context(), services.EncryptInput{
		KeyActionInput: services.KeyActionInput{Identifier: params.ID},
		Parameters:     cp,
		IV:             body.IV,
		Plaintext:      body.Plaintext,
		AAD:            body.AAD,
	})
	if err != nil {
		r.handleError(ctx, err)
		return
	}
	ctx.JSON(200, out)
}

func (r *kmsHttpRoutes) DecryptMessage(ctx *gin.Context) {
	type uriParams struct {
		ID string `uri:"id" binding:"required"`
	}
	var params uriParams
	if err := ctx.ShouldBindUri(&params); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}
	ctx.Request.Body = http.MaxBytesReader(ctx.Writer, ctx.Request.Body, maxCipherBody)
	var body resources.DecryptBody
	if err := ctx.ShouldBindJSON(&body); err != nil {
		writeBindError(ctx, err)
		return
	}
	if len(body.Ciphertext) > maxCipherPayload {
		ctx.JSON(400, gin.H{"err": fmt.Sprintf("ciphertext is larger than %d bytes", maxCipherPayload)})
		return
	}
	cp, err := cipherParameters(body.Mode, body.Padding)
	if err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}
	out, err := r.svc.DecryptMessage(ctx.Request.Context(), services.DecryptInput{
		KeyActionInput: services.KeyActionInput{Identifier: params.ID},
		Parameters:     cp,
		Ciphertext:     body.Ciphertext,
		IV:             body.IV,
		Tag:            body.Tag,
		AAD:            body.AAD,
	})
	if err != nil {
		r.handleError(ctx, err)
		return
	}
	ctx.JSON(200, out)
}

func (r *kmsHttpRoutes) VerifySignature(ctx *gin.Context) {
	type uriParams struct {
		ID string `uri:"id" binding:"required"`
	}

	var params uriParams
	if err := ctx.ShouldBindUri(&params); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}

	var requestBody resources.VerifySignBody
	if err := ctx.BindJSON(&requestBody); err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}

	valid, err := r.svc.VerifySignature(ctx.Request.Context(), services.VerifySignInput{
		Identifier:  params.ID,
		Algorithm:   requestBody.Algorithm,
		Signature:   requestBody.Signature,
		Message:     requestBody.Message,
		MessageType: requestBody.MessageType,
	})
	if err != nil {
		r.handleError(ctx, err)
		return
	}
	ctx.JSON(200, valid)
}

func (r *kmsHttpRoutes) GetStats(ctx *gin.Context) {
	queryParams, err := FilterQuery(ctx.Request, resources.KMSFilterableFields)
	if err != nil {
		ctx.JSON(400, gin.H{"err": err.Error()})
		return
	}

	stats, err := r.svc.GetKeyStats(ctx.Request.Context(), services.GetKeyStatsInput{
		QueryParameters: queryParams,
	})
	if err != nil {
		r.handleError(ctx, err)
		return
	}

	ctx.JSON(200, stats)
}
