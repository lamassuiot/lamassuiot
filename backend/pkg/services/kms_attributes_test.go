package services

import (
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func names(attrs []kmip.Attribute) []string {
	out := []string{}
	for _, a := range attrs {
		out = append(out, a.Name)
	}
	return out
}

func TestGetKeyAttributesSelected(t *testing.T) {
	svc, _, _, key := lifecycleKMS(t)
	got, err := svc.GetKeyAttributes(ctx, services.GetKeyAttributesInput{KeyActionInput: byKey(key.ID),
		Names: []string{"State", "CryptographicUsageMask", "DeactivationDate", "UniqueIdentifier"}})
	require.NoError(t, err)
	assert.Equal(t, key.ID, got.ID)
	assert.Equal(t, []kmip.Attribute{
		{Name: "UniqueIdentifier", Value: key.ID},
		{Name: "CryptographicUsageMask", Value: kmip.UsageSign | kmip.UsageCertificateSign | kmip.UsageCRLSign},
		{Name: "State", Value: kmip.StateActive},
	}, got.Attributes, "in the order of the attribute rules; an attribute without value is left out")
}

func TestGetKeyAttributesAll(t *testing.T) {
	svc, _, _, key := lifecycleKMS(t)
	_, err := svc.RevokeKey(ctx, cessation(key.ID))
	require.NoError(t, err)
	got, err := svc.GetKeyAttributes(ctx, services.GetKeyAttributesInput{KeyActionInput: byKey(key.ID)})
	require.NoError(t, err)
	assert.Equal(t, []string{"UniqueIdentifier", "ObjectType", "CryptographicAlgorithm", "CryptographicLength",
		"CryptographicUsageMask", "State", "Name", "Link", "InitialDate", "ActivationDate", "DeactivationDate", "LastChangeDate",
		"RevocationReason", "Sensitive", "AlwaysSensitive", "Extractable", "NeverExtractable"}, names(got.Attributes))
	byName := map[string]any{}
	for _, a := range got.Attributes {
		byName[a.Name] = a.Value
	}
	assert.Equal(t, kmip.PrivateKey, byName["ObjectType"])
	assert.Equal(t, kmip.ECDSA, byName["CryptographicAlgorithm"])
	assert.Equal(t, int32(256), byName["CryptographicLength"])
	assert.Equal(t, kmip.StateDeactivated, byName["State"])
	assert.Equal(t, kmip.Name{Value: "k", Type: kmip.NameTypeUninterpretedTextString}, byName["Name"])
	assert.Equal(t, kmip.Link{Type: kmip.LinkPublicKey, LinkedObjectID: key.PublicKeyID}, byName["Link"])
	assert.Equal(t, kmip.RevocationReason{Code: kmip.RevocationCessationOfOperation}, byName["RevocationReason"])
}

func TestGetKeyAttributesMultiInstance(t *testing.T) {
	svc, repo, _, key := lifecycleKMS(t)
	repo.object(key.ID).AlternativeNames = []string{"a1", "a2"}
	repo.object(key.ID).ObjectGroups = []string{"g1"}
	got, err := svc.GetKeyAttributes(ctx, services.GetKeyAttributesInput{KeyActionInput: byKey(key.ID),
		Names: []string{"AlternativeName", "ObjectGroup"}})
	require.NoError(t, err)
	assert.Equal(t, []kmip.Attribute{
		{Name: "AlternativeName", Index: 0, Value: kmip.Name{Value: "a1", Type: kmip.NameTypeUninterpretedTextString}},
		{Name: "AlternativeName", Index: 1, Value: kmip.Name{Value: "a2", Type: kmip.NameTypeUninterpretedTextString}},
		{Name: "ObjectGroup", Index: 0, Value: "g1"},
	}, got.Attributes)
}

func TestGetKeyAttributesUnknownName(t *testing.T) {
	svc, _, _, key := lifecycleKMS(t)
	_, err := svc.GetKeyAttributes(ctx, services.GetKeyAttributesInput{KeyActionInput: byKey(key.ID), Names: []string{"Foo"}})
	assert.ErrorIs(t, err, errs.ErrValidateBadRequest)
}

func TestGetKeyAttributesPublicHalfByObjectID(t *testing.T) {
	svc, _, _, key := lifecycleKMS(t)
	got, err := svc.GetKeyAttributes(ctx, services.GetKeyAttributesInput{
		KeyActionInput: services.KeyActionInput{ObjectID: key.PublicKeyID}, Names: []string{"ObjectType", "Link", "Name"}})
	require.NoError(t, err)
	assert.Equal(t, key.PublicKeyID, got.ID)
	assert.Equal(t, []kmip.Attribute{
		{Name: "ObjectType", Value: kmip.PublicKey},
		{Name: "Link", Value: kmip.Link{Type: kmip.LinkPrivateKey, LinkedObjectID: key.ID}},
	}, got.Attributes, "the public half of a pair has no name")
}
