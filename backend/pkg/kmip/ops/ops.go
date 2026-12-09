// Package ops holds one handler per KMIP operation: it decodes the request payload, calls KMSService, which holds every
// rule, and encodes the response payload. Operations name one managed object by its Unique Identifier (C3).
package ops

import (
	"context"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/kmip/dispatch"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/attrs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/ttlv"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
)

// Register adds the handlers of the C3 and C4 operations to d.
func Register(d *dispatch.Dispatcher, svc services.KMSService) {
	h := handlers{svc: svc}
	d.Register(kmip.OpCreate, h.create)
	d.Register(kmip.OpCreateKeyPair, h.createKeyPair)
	d.Register(kmip.OpEncrypt, h.encrypt)
	d.Register(kmip.OpDecrypt, h.decrypt)
	d.Register(kmip.OpSign, h.sign)
	d.Register(kmip.OpSignatureVerify, h.signatureVerify)
	d.Register(kmip.OpActivate, h.activate)
	d.Register(kmip.OpRevoke, h.revoke)
	d.Register(kmip.OpDestroy, h.destroy)
	d.Register(kmip.OpCheck, h.check)
	d.Register(kmip.OpGetAttributes, h.getAttributes)
	d.Register(kmip.OpGetAttributeList, h.getAttributeList)
}

type handlers struct{ svc services.KMSService }

// decode reads the request payload into v; an item without payload decodes as an empty one.
func decode(item dispatch.Item, v any) error {
	payload := item.Payload
	if payload == nil {
		payload = &ttlv.Node{Tag: ttlv.TagRequestPayload, Type: ttlv.TypeStructure}
	}
	if err := ttlv.Unmarshal(payload, v); err != nil {
		return invalidField(err.Error())
	}
	return nil
}

// object is the managed object a request names. Without a Unique Identifier the ID Placeholder would be used, which
// arrives with batches in C7.
func object(id *string) (services.KeyActionInput, error) {
	if id == nil || *id == "" {
		return services.KeyActionInput{}, invalidField("Unique Identifier required: the ID Placeholder is not supported yet")
	}
	return services.KeyActionInput{ObjectID: *id}, nil
}

func respond(v any) (*ttlv.Node, error) { return ttlv.Marshal(ttlv.TagResponsePayload, v) }

func (h handlers) simple(ctx context.Context, item dispatch.Item, run func(services.KeyActionInput) error) (*ttlv.Node, error) {
	var req idRequest
	if err := decode(item, &req); err != nil {
		return nil, err
	}
	target, err := object(req.UniqueIdentifier)
	if err != nil {
		return nil, err
	}
	if err := run(target); err != nil {
		return nil, resultError(err)
	}
	return respond(idResponse{UniqueIdentifier: target.ObjectID})
}

func (h handlers) activate(ctx context.Context, item dispatch.Item) (*ttlv.Node, error) {
	return h.simple(ctx, item, func(in services.KeyActionInput) error {
		_, err := h.svc.ActivateKey(ctx, in)
		return err
	})
}

func (h handlers) destroy(ctx context.Context, item dispatch.Item) (*ttlv.Node, error) {
	return h.simple(ctx, item, func(in services.KeyActionInput) error {
		_, err := h.svc.DestroyKey(ctx, in)
		return err
	})
}

func (h handlers) revoke(ctx context.Context, item dispatch.Item) (*ttlv.Node, error) {
	var req revokeRequest
	if err := decode(item, &req); err != nil {
		return nil, err
	}
	target, err := object(req.UniqueIdentifier)
	if err != nil {
		return nil, err
	}
	if req.Reason == nil {
		return nil, invalidField("Revocation Reason required")
	}
	if _, err := h.svc.RevokeKey(ctx, services.RevokeKeyInput{KeyActionInput: target, Reason: req.Reason.Code,
		Message: req.Reason.Message, CompromiseOccurrenceDate: req.CompromiseOccurrenceDate}); err != nil {
		return nil, resultError(err)
	}
	return respond(idResponse{UniqueIdentifier: target.ObjectID})
}

func (h handlers) check(ctx context.Context, item dispatch.Item) (*ttlv.Node, error) {
	var req checkRequest
	if err := decode(item, &req); err != nil {
		return nil, err
	}
	target, err := object(req.UniqueIdentifier)
	if err != nil {
		return nil, err
	}
	out, err := h.svc.CheckKey(ctx, services.CheckKeyInput{KeyActionInput: target, UsageMask: req.UsageMask,
		UsageLimitsCount: req.UsageLimitsCount})
	if err != nil && out != nil {
		payload, encodeErr := respond(checkResponse{UsageMask: out.DeniedUsageMask, UsageLimitsCount: out.DeniedUsageLimitsCount})
		if encodeErr != nil {
			return nil, encodeErr
		}
		return payload, resultError(err)
	}
	if err != nil {
		return nil, resultError(err)
	}
	return respond(checkResponse{UniqueIdentifier: target.ObjectID})
}

func (h handlers) getAttributes(ctx context.Context, item dispatch.Item) (*ttlv.Node, error) {
	var req getAttributesRequest
	if err := decode(item, &req); err != nil {
		return nil, err
	}
	target, err := object(req.UniqueIdentifier)
	if err != nil {
		return nil, err
	}
	in := services.GetKeyAttributesInput{KeyActionInput: target}
	for _, ref := range req.References {
		if ref.Type != ttlv.TypeEnumeration {
			continue // a vendor attribute: the KMS stores none, so it is absent (§6.1.20)
		}
		v, _ := ref.Value.(uint32)
		name := ttlv.Tag(v).String()
		if _, supported := attrs.Lookup(name); !supported {
			continue // an attribute the KMS does not keep has no value: absent (§6.1.20)
		}
		in.Names = append(in.Names, name)
	}
	// Only unsupported references: the service is still asked, so an unknown object is Item Not Found, and its
	// attributes are not answered.
	onlyUnsupported := len(req.References) > 0 && len(in.Names) == 0
	attrs, err := h.svc.GetKeyAttributes(ctx, in)
	if err != nil {
		return nil, resultError(err)
	}
	list := &ttlv.Node{Tag: ttlv.TagAttributes, Type: ttlv.TypeStructure}
	if onlyUnsupported {
		return respond(getAttributesResponse{UniqueIdentifier: target.ObjectID, Attributes: list})
	}
	for _, a := range attrs.Attributes {
		n, err := attributeNode(a)
		if err != nil {
			return nil, err
		}
		list.Children = append(list.Children, n)
	}
	return respond(getAttributesResponse{UniqueIdentifier: target.ObjectID, Attributes: list})
}

func (h handlers) getAttributeList(ctx context.Context, item dispatch.Item) (*ttlv.Node, error) {
	var req idRequest
	if err := decode(item, &req); err != nil {
		return nil, err
	}
	target, err := object(req.UniqueIdentifier)
	if err != nil {
		return nil, err
	}
	attrs, err := h.svc.GetKeyAttributes(ctx, services.GetKeyAttributesInput{KeyActionInput: target})
	if err != nil {
		return nil, resultError(err)
	}
	out := getAttributeListResponse{UniqueIdentifier: target.ObjectID}
	seen := map[string]bool{}
	for _, a := range attrs.Attributes {
		if seen[a.Name] {
			continue
		}
		seen[a.Name] = true
		tag, ok := ttlv.TagByName(a.Name)
		if !ok {
			continue
		}
		out.References = append(out.References, uint32(tag))
	}
	return respond(out)
}
