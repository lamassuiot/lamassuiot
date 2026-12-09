package ca

import (
	"context"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An AES key never signs for a CA (C4 D15): neither an existing one nor a CA asking for an AES key.
func TestCARefusesAESKey(t *testing.T) {
	require.NoError(t, serverTest.BeforeEach())
	ctx := context.Background()
	profile := newKeyRefsProfile(t)
	aes, err := serverTest.KMS.Service.CreateKey(ctx, services.CreateKeyInput{Algorithm: "AES", Size: 256, Name: "not-a-ca-key"})
	require.NoError(t, err)

	for name, meta := range map[string]models.KeyMetadata{
		"existing AES key": {KeyID: aes.ID},
		"new AES key":      {Type: models.KeyTypeAES, Bits: 256},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := serverTest.CA.Service.CreateCA(ctx, services.CreateCAInput{
				KeyMetadata:  meta,
				Subject:      models.Subject{CommonName: "aes-ca-" + name},
				CAExpiration: models.Validity{Type: models.Duration, Duration: models.TimeDuration(24 * time.Hour)},
				ProfileID:    profile.ID,
			})
			assert.ErrorIs(t, err, errs.ErrValidateBadRequest)
			_, err = serverTest.CA.HttpCASDK.CreateCA(ctx, services.CreateCAInput{
				KeyMetadata:  meta,
				Subject:      models.Subject{CommonName: "aes-ca-http-" + name},
				CAExpiration: models.Validity{Type: models.Duration, Duration: models.TimeDuration(24 * time.Hour)},
				ProfileID:    profile.ID,
			})
			assert.ErrorIs(t, err, errs.ErrValidateBadRequest, "over REST too (400, not 500)")
		})
	}
}

// A certificate never gets an AES key either (final review, finding 1): neither a new one, which would be left orphaned,
// nor an existing one.
func TestCreateCertificateRefusesAESKey(t *testing.T) {
	require.NoError(t, serverTest.BeforeEach())
	ctx := context.Background()
	issuer := createKeyRefsCA(t, "aes-cert-issuer", newKeyRefsProfile(t).ID, "")
	aes, err := serverTest.KMS.Service.CreateKey(ctx, services.CreateKeyInput{Algorithm: "AES", Size: 256, Name: "not-a-cert-key"})
	require.NoError(t, err)
	before, err := serverTest.KMS.Service.GetKeyStats(ctx, services.GetKeyStatsInput{})
	require.NoError(t, err)

	for name, spec := range map[string]services.CertificateKeySpec{
		"new AES key":      {Type: models.KeyTypeAES, Bits: 256},
		"existing AES key": {KeyIdentifier: aes.ID},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := serverTest.CA.Service.CreateCertificate(ctx, services.CreateCertificateInput{
				CAID: issuer.ID, KeySpec: spec, Subject: models.Subject{CommonName: "aes-cert-" + name},
			})
			assert.ErrorIs(t, err, errs.ErrInvalidKeySpec)
			_, err = serverTest.CA.HttpCASDK.CreateCertificate(ctx, services.CreateCertificateInput{
				CAID: issuer.ID, KeySpec: spec, Subject: models.Subject{CommonName: "aes-cert-http-" + name},
			})
			assert.ErrorIs(t, err, errs.ErrInvalidKeySpec, "over REST too (400, not 500)")
		})
	}
	after, err := serverTest.KMS.Service.GetKeyStats(ctx, services.GetKeyStatsInput{})
	require.NoError(t, err)
	assert.Equal(t, before.TotalKeys, after.TotalKeys, "no key was created")
}
