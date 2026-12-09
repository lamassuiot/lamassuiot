package services

import (
	"context"
	"fmt"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/attrs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/lifecycle"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
)

// objectAttributes projects a stored object onto the KMIP attributes the KMS supports, in the order of attrs.Supported.
// Attributes without value are left out (§6.1.20).
func objectAttributes(o *models.ManagedObject, now time.Time) ([]kmip.Attribute, error) {
	lo, err := lifecycleObject(o)
	if err != nil {
		return nil, err
	}
	values := map[string][]any{
		"UniqueIdentifier":       {o.ID},
		"ObjectType":             {lo.Type},
		"CryptographicLength":    {int32(o.Length)},
		"CryptographicUsageMask": {lo.Mask},
		"State":                  {lifecycle.Effective(lo, now)},
		"Sensitive":              {o.Sensitive},
		"AlwaysSensitive":        {o.AlwaysSensitive},
		"Extractable":            {o.Extractable},
		"NeverExtractable":       {o.NeverExtractable},
	}
	if alg, ok := kmipAlgorithm(o.Algorithm); ok {
		values["CryptographicAlgorithm"] = []any{alg}
	}
	if o.Name != "" {
		values["Name"] = []any{kmip.Name{Value: o.Name, Type: kmip.NameTypeUninterpretedTextString}}
	}
	for _, a := range o.AlternativeNames {
		values["AlternativeName"] = append(values["AlternativeName"], kmip.Name{Value: a, Type: kmip.NameTypeUninterpretedTextString})
	}
	for _, g := range o.ObjectGroups {
		values["ObjectGroup"] = append(values["ObjectGroup"], g)
	}
	for _, l := range o.Links {
		values["Link"] = append(values["Link"], l)
	}
	dates := map[string]*time.Time{
		"InitialDate": o.InitialDate, "ActivationDate": o.ActivationDate, "DeactivationDate": o.DeactivationDate,
		"DestroyDate": o.DestroyDate, "CompromiseOccurrenceDate": o.CompromiseOccurrenceDate,
		"CompromiseDate": o.CompromiseDate, "LastChangeDate": o.LastChangeDate, "OriginalCreationDate": o.OriginalCreationDate,
	}
	for name, d := range dates {
		if d != nil {
			values[name] = []any{d.UTC()}
		}
	}
	if o.RevocationReason != nil {
		values["RevocationReason"] = []any{*o.RevocationReason}
	}
	if o.UsageLimits != nil {
		values["UsageLimits"] = []any{*o.UsageLimits}
	}
	if o.CryptographicParameters != nil {
		values["CryptographicParameters"] = []any{*o.CryptographicParameters}
	}

	var out []kmip.Attribute
	for _, r := range attrs.Supported() {
		for i, v := range values[r.Name] {
			out = append(out, kmip.Attribute{Name: r.Name, Index: i, Value: v})
		}
	}
	return out, nil
}

// attributeTarget is the object an attribute read or Check is about: the private object of a key (its only object
// when public-only), or ObjectID.
func (svc *KMSServiceBackend) attributeTarget(ctx context.Context, in services.KeyActionInput) (*models.ManagedObject, error) {
	objects, err := svc.actionTarget(ctx, in)
	if err != nil {
		return nil, err
	}
	return objects[0], nil
}

func (svc *KMSServiceBackend) GetKeyAttributes(ctx context.Context, input services.GetKeyAttributesInput) (*services.KeyAttributes, error) {
	wanted := map[string]bool{}
	for _, n := range input.Names {
		if _, ok := attrs.Lookup(n); !ok {
			return nil, fmt.Errorf("%w: unknown or unsupported attribute %q", errs.ErrValidateBadRequest, n)
		}
		wanted[n] = true
	}
	o, err := svc.attributeTarget(ctx, input.KeyActionInput)
	if err != nil {
		return nil, err
	}
	all, err := objectAttributes(o, time.Now())
	if err != nil {
		return nil, err
	}
	out := &services.KeyAttributes{ID: o.ID, Attributes: []kmip.Attribute{}}
	for _, a := range all {
		if len(wanted) == 0 || wanted[a.Name] {
			out.Attributes = append(out.Attributes, a)
		}
	}
	return out, nil
}

func (svc *KMSServiceBackend) CheckKey(ctx context.Context, input services.CheckKeyInput) (*services.CheckKeyOutput, error) {
	o, err := svc.attributeTarget(ctx, input.KeyActionInput)
	if err != nil {
		return nil, err
	}
	lo, err := lifecycleObject(o)
	if err != nil {
		return nil, err
	}
	r := lifecycle.Check(lo, input.UsageMask, input.UsageLimitsCount, time.Now())
	out := &services.CheckKeyOutput{ID: o.ID}
	if r.MaskDenied {
		out.DeniedUsageMask = input.UsageMask
	}
	if r.CountDenied {
		out.DeniedUsageLimitsCount = input.UsageLimitsCount
	}
	switch {
	case r.MaskDenied:
		return out, fmt.Errorf("%w: %v", errs.ErrKeyUsageNotAllowed, input.UsageMask.Names())
	case r.CountDenied:
		return out, fmt.Errorf("%w: %d units", errs.ErrKeyUsageLimitExceeded, *input.UsageLimitsCount)
	}
	return out, nil
}
