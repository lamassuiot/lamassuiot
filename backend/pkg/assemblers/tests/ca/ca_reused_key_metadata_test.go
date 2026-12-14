package ca

import (
	"context"
	"crypto/x509"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/require"
)

func TestCreateCAReusedKeyMetadata(t *testing.T) {
	require.NoError(t, serverTest.BeforeEach())
	ctx := context.Background()
	svc := serverTest.CA.Service
	profile := newKeyRefsProfile(t)
	issuer := createKeyRefsCA(t, "metadata-issuer", profile.ID, "")

	for _, keySpec := range []struct {
		name     string
		keyType  models.KeyType
		bits     int
		strength models.KeyStrength
	}{
		{"RSA", models.KeyType(x509.RSA), 2048, models.KeyStrengthMedium},
		{"ECDSA", models.KeyType(x509.ECDSA), 256, models.KeyStrengthHigh},
	} {
		t.Run(keySpec.name, func(t *testing.T) {
			original, err := svc.CreateCA(ctx, services.CreateCAInput{
				KeyMetadata:  models.KeyMetadata{Type: keySpec.keyType, Bits: keySpec.bits},
				Subject:      models.Subject{CommonName: "metadata-original-" + keySpec.name},
				CAExpiration: models.Validity{Type: models.Duration, Duration: models.TimeDuration(24 * time.Hour)},
				ProfileID:    profile.ID,
			})
			require.NoError(t, err)
			// A fresh root must be labelled like any reuse of the same key material.
			require.Equal(t,
				models.KeyStrengthMetadata{Type: keySpec.keyType, Bits: keySpec.bits, Strength: keySpec.strength},
				original.Certificate.KeyMetadata)
			for _, scenario := range []struct {
				name, parent string
				metadata     models.KeyMetadata
			}{
				{"root-key-id-only", "", models.KeyMetadata{KeyID: keyURI(&original.Certificate)}},
				{"root-conflicting-metadata", "", models.KeyMetadata{KeyID: keyURI(&original.Certificate), Type: models.KeyType(x509.DSA), Bits: 123}},
				{"cross-signed-key-id-only", issuer.ID, models.KeyMetadata{KeyID: keyURI(&original.Certificate)}},
				{"cross-signed-conflicting-metadata", issuer.ID, models.KeyMetadata{KeyID: keyURI(&original.Certificate), Type: models.KeyType(x509.DSA), Bits: 123}},
			} {
				t.Run(scenario.name, func(t *testing.T) {
					created, err := svc.CreateCA(ctx, services.CreateCAInput{
						ParentID:     scenario.parent,
						KeyMetadata:  scenario.metadata,
						Subject:      models.Subject{CommonName: "metadata-" + keySpec.name + "-" + scenario.name},
						CAExpiration: models.Validity{Type: models.Duration, Duration: models.TimeDuration(12 * time.Hour)},
						ProfileID:    profile.ID,
					})
					require.NoError(t, err)
					expected := models.KeyStrengthMetadata{Type: keySpec.keyType, Bits: keySpec.bits, Strength: keySpec.strength}
					require.Equal(t, expected, created.Certificate.KeyMetadata)
					require.Equal(t, original.Certificate.KeyID, created.Certificate.KeyID)
					stored, err := svc.GetCAByID(ctx, services.GetCAByIDInput{CAID: created.ID})
					require.NoError(t, err)
					require.Equal(t, expected, stored.Certificate.KeyMetadata)
				})
			}
		})
	}
}
