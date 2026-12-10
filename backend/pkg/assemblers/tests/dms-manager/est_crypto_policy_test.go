package dmsmanager

import (
	"context"
	"crypto/elliptic"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/globalsign/est"
	"github.com/google/uuid"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/assemblers/tests"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/config"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/keypolicy"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An EST enrollment whose CSR key the system crypto policy refuses gets a 4xx and no certificate.
func TestESTEnrollRefusesRestrictedKey(t *testing.T) {
	strict := keypolicy.DefaultRestricted()
	server, err := tests.TestServiceBuilder{}.
		WithDatabase("ca", "devicemanager", "dmsmanager", "kms").
		WithService(tests.CA, tests.DEVICE_MANAGER, tests.DMS_MANAGER).
		WithKMSCryptoPolicy(config.CryptoPolicy{RestrictedAlgorithms: &strict}).
		Build(t)
	require.NoError(t, err)
	ctx := context.Background()

	profile, err := server.CA.Service.CreateIssuanceProfile(ctx, services.CreateIssuanceProfileInput{Profile: models.IssuanceProfile{
		Validity: models.Validity{Type: models.Duration, Duration: models.TimeDuration(24 * time.Hour)}}})
	require.NoError(t, err)
	newCA := func(cn string) *models.CACertificate {
		ca, err := server.CA.Service.CreateCA(ctx, services.CreateCAInput{
			KeyMetadata: models.KeyMetadata{Type: models.KeyType(x509.ECDSA), Bits: 384}, Subject: models.Subject{CommonName: cn},
			CAExpiration: models.Validity{Type: models.Duration, Duration: models.TimeDuration(48 * time.Hour)},
			ProfileID:    profile.ID, Metadata: map[string]any{}})
		require.NoError(t, err)
		return ca
	}
	bootstrapCA, enrollCA := newCA("bootstrap-ca"), newCA("enrollment-ca")

	dms, err := server.DMSManager.Service.CreateDMS(ctx, services.CreateDMSInput{ID: uuid.NewString(), Name: "strict", Metadata: map[string]any{},
		Settings: models.DMSSettings{
			EnrollmentSettings: models.EnrollmentSettings{
				EnrollmentProtocol: models.EST,
				EnrollmentCA:       enrollCA.ID,
				EnrollmentOptionsESTRFC7030: models.EnrollmentOptionsESTRFC7030{
					AuthMode:        models.ESTAuthModeClientCertificate,
					AuthOptionsMTLS: models.AuthOptionsClientCertificate{ChainLevelValidation: -1, ValidationCAs: []string{bootstrapCA.ID}},
				},
				DeviceProvisionProfile: models.DeviceProvisionProfile{Icon: "BiSolidCreditCardFront", IconColor: "#25ee32", Metadata: map[string]any{}, Tags: []string{}},
				RegistrationMode:       models.JITP,
			},
			ReEnrollmentSettings: models.ReEnrollmentSettings{
				ReEnrollmentOptionsESTRFC7030: models.EnrollmentOptionsESTRFC7030{AuthMode: models.ESTAuthModeClientCertificate},
				ReEnrollmentDelta:             models.TimeDuration(time.Hour),
			},
			CADistributionSettings: models.CADistributionSettings{IncludeEnrollmentCA: true, ManagedCAs: []string{}},
		}})
	require.NoError(t, err)

	bootKey, err := chelpers.GenerateECDSAKey(elliptic.P384())
	require.NoError(t, err)
	bootCSR, err := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "boot"}, bootKey)
	require.NoError(t, err)
	bootCrt, err := server.CA.Service.SignCertificate(ctx, services.SignCertificateInput{CAID: bootstrapCA.ID,
		CertRequest: (*models.X509CertificateRequest)(bootCSR), IssuanceProfileID: profile.ID})
	require.NoError(t, err)

	estCli := est.Client{Host: fmt.Sprintf("localhost:%d", server.DMSManager.Port), AdditionalPathSegment: dms.ID,
		Certificates: []*x509.Certificate{(*x509.Certificate)(bootCrt.Certificate)}, PrivateKey: bootKey, InsecureSkipVerify: true}

	weakKey, err := chelpers.GenerateECDSAKey(elliptic.P256())
	require.NoError(t, err)
	weakCSR, err := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "weak-device"}, weakKey)
	require.NoError(t, err)
	_, err = estCli.Enroll(ctx, weakCSR)
	require.Error(t, err)
	var estErr est.Error
	require.True(t, errors.As(err, &estErr), "EST error: %v", err)
	assert.Equal(t, http.StatusBadRequest, estErr.StatusCode(), "a refused key is a client error: %v", err)
	assert.Contains(t, err.Error(), "crypto policy violation")

	issued := 0
	_, err = server.CA.Service.GetCertificatesByCA(ctx, services.GetCertificatesByCAInput{CAID: enrollCA.ID,
		ListInput: resources.ListInput[models.Certificate]{ExhaustiveRun: true, QueryParameters: &resources.QueryParameters{},
			ApplyFunc: func(c models.Certificate) {
				if c.Subject.CommonName == "weak-device" {
					issued++
				}
			}}})
	require.NoError(t, err)
	assert.Zero(t, issued, "no certificate is issued for a refused key")
}
