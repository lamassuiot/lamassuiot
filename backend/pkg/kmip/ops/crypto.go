package ops

import (
	"context"
	"fmt"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/kmip/dispatch"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/cryptopolicy"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
)

// Encrypt (§6.1.19), Decrypt (§6.1.17), Sign (§6.1.53) and Signature Verify (§6.1.54), single-part only: a request that
// starts or continues a multi-part operation is Feature Not Supported.

type cryptoRequest struct {
	UniqueIdentifier *string    `ttlv:"UniqueIdentifier"`
	Parameters       *ttlv.Node `ttlv:"CryptographicParameters"`
	Data             []byte     `ttlv:"Data,omitempty"`
	DigestedData     []byte     `ttlv:"DigestedData,omitempty"`
	SignatureData    []byte     `ttlv:"SignatureData,omitempty"`
	IV               []byte     `ttlv:"IVCounterNonce,omitempty"`
	AAD              []byte     `ttlv:"AuthenticatedEncryptionAdditionalData,omitempty"`
	Tag              []byte     `ttlv:"AuthenticatedEncryptionTag,omitempty"`
	CorrelationValue []byte     `ttlv:"CorrelationValue,omitempty"`
	InitIndicator    *bool      `ttlv:"InitIndicator"`
	FinalIndicator   *bool      `ttlv:"FinalIndicator"`
}

type encryptResponse struct {
	UniqueIdentifier string `ttlv:"UniqueIdentifier"`
	Data             []byte `ttlv:"Data"`
	IV               []byte `ttlv:"IVCounterNonce,omitempty"`
	Tag              []byte `ttlv:"AuthenticatedEncryptionTag,omitempty"`
}

type decryptResponse struct {
	UniqueIdentifier string `ttlv:"UniqueIdentifier"`
	Data             []byte `ttlv:"Data"`
}

type signResponse struct {
	UniqueIdentifier string `ttlv:"UniqueIdentifier"`
	SignatureData    []byte `ttlv:"SignatureData"`
}

type verifyResponse struct {
	UniqueIdentifier  string `ttlv:"UniqueIdentifier"`
	ValidityIndicator uint32 `ttlv:"ValidityIndicator"`
}

// knownParameters are the Cryptographic Parameters fields kmip.CryptographicParameters reads.
var knownParameters = map[string]bool{"BlockCipherMode": true, "PaddingMethod": true, "HashingAlgorithm": true,
	"DigitalSignatureAlgorithm": true, "CryptographicAlgorithm": true, "RandomIV": true, "IVLength": true, "TagLength": true}

// decodeParameters reads a Cryptographic Parameters structure; the fields the KMS does not read go to Other, for the
// crypto policy to refuse. n may be nil.
func decodeParameters(n *ttlv.Node) (*kmip.CryptographicParameters, error) {
	if n == nil {
		return nil, nil
	}
	var p kmip.CryptographicParameters
	if err := ttlv.Unmarshal(n, &p); err != nil {
		return nil, invalidField("CryptographicParameters: " + err.Error())
	}
	for _, c := range n.Children {
		if name := c.Tag.String(); !knownParameters[name] {
			p.Other = append(p.Other, name)
		}
	}
	return &p, nil
}

// singlePart decodes a cryptographic request and refuses multi-part operations.
func singlePart(item dispatch.Item) (cryptoRequest, services.KeyActionInput, *kmip.CryptographicParameters, error) {
	var req cryptoRequest
	if err := decode(item, &req); err != nil {
		return req, services.KeyActionInput{}, nil, err
	}
	target, err := object(req.UniqueIdentifier)
	if err != nil {
		return req, target, nil, err
	}
	if req.CorrelationValue != nil || req.InitIndicator != nil || req.FinalIndicator != nil {
		return req, target, nil, resultError(errs.ErrFeatureNotSupported)
	}
	params, err := decodeParameters(req.Parameters)
	return req, target, params, err
}

func (h handlers) encrypt(ctx context.Context, item dispatch.Item) (*ttlv.Node, error) {
	req, target, params, err := singlePart(item)
	if err != nil {
		return nil, err
	}
	out, err := h.svc.EncryptMessage(ctx, services.EncryptInput{KeyActionInput: target, Parameters: params, IV: req.IV,
		Plaintext: req.Data, AAD: req.AAD})
	if err != nil {
		return nil, resultError(err)
	}
	iv := out.IV
	if req.IV != nil {
		iv = nil // returned only when the server generated it (§6.1.19)
	}
	return respond(encryptResponse{UniqueIdentifier: target.ObjectID, Data: out.Ciphertext, IV: iv, Tag: out.Tag})
}

func (h handlers) decrypt(ctx context.Context, item dispatch.Item) (*ttlv.Node, error) {
	req, target, params, err := singlePart(item)
	if err != nil {
		return nil, err
	}
	out, err := h.svc.DecryptMessage(ctx, services.DecryptInput{KeyActionInput: target, Parameters: params, Ciphertext: req.Data,
		IV: req.IV, Tag: req.Tag, AAD: req.AAD})
	if err != nil {
		return nil, resultError(err)
	}
	return respond(decryptResponse{UniqueIdentifier: target.ObjectID, Data: out.Plaintext})
}

// signatureInput resolves the algorithm of a Sign or Signature Verify from its parameters and the key's algorithm, and
// the message from Data (raw) or Digested Data (hashed).
func (h handlers) signatureInput(ctx context.Context, req cryptoRequest, target services.KeyActionInput,
	params *kmip.CryptographicParameters) (string, []byte, models.SignMessageType, error) {
	if (req.Data == nil) == (req.DigestedData == nil) {
		return "", nil, "", invalidField("give either Data or Digested Data")
	}
	attrs, err := h.svc.GetKeyAttributes(ctx, services.GetKeyAttributesInput{KeyActionInput: target, Names: []string{"CryptographicAlgorithm"}})
	if err != nil {
		return "", nil, "", resultError(err)
	}
	var keyAlg kmip.CryptographicAlgorithm
	for _, a := range attrs.Attributes {
		if v, ok := a.Value.(kmip.CryptographicAlgorithm); ok && a.Name == "CryptographicAlgorithm" {
			keyAlg = v
		}
	}
	if keyAlg == kmip.AES {
		return "", nil, "", resultError(fmt.Errorf("%w: a symmetric key does not sign", errs.ErrKeyUsageNotAllowed))
	}
	alg, err := cryptopolicy.SignatureAlgorithm(params, keyAlg)
	if err != nil {
		return "", nil, "", &kmip.ResultError{Reason: kmip.ReasonBadCryptographicParameters, Message: err.Error()}
	}
	if req.DigestedData != nil {
		return alg, req.DigestedData, models.Hashed, nil
	}
	return alg, req.Data, models.Raw, nil
}

func (h handlers) sign(ctx context.Context, item dispatch.Item) (*ttlv.Node, error) {
	req, target, params, err := singlePart(item)
	if err != nil {
		return nil, err
	}
	alg, message, messageType, err := h.signatureInput(ctx, req, target, params)
	if err != nil {
		return nil, err
	}
	sig, err := h.svc.SignMessage(ctx, services.SignMessageInput{ObjectID: target.ObjectID, Algorithm: alg, Message: message,
		MessageType: messageType})
	if err != nil {
		return nil, resultError(err)
	}
	return respond(signResponse{UniqueIdentifier: target.ObjectID, SignatureData: sig.Signature})
}

func (h handlers) signatureVerify(ctx context.Context, item dispatch.Item) (*ttlv.Node, error) {
	req, target, params, err := singlePart(item)
	if err != nil {
		return nil, err
	}
	if req.SignatureData == nil {
		return nil, invalidField("Signature Data required")
	}
	alg, message, messageType, err := h.signatureInput(ctx, req, target, params)
	if err != nil {
		return nil, err
	}
	result, err := h.svc.VerifySignature(ctx, services.VerifySignInput{ObjectID: target.ObjectID, Algorithm: alg,
		Message: message, Signature: req.SignatureData, MessageType: messageType})
	if err != nil {
		return nil, resultError(err)
	}
	indicator := "Invalid"
	if result.Valid {
		indicator = "Valid"
	}
	v, _ := ttlv.EnumByName(ttlv.TagValidityIndicator, indicator)
	return respond(verifyResponse{UniqueIdentifier: target.ObjectID, ValidityIndicator: v})
}
