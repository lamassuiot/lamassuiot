package dmsmanager

import (
	"context"
	"crypto/elliptic"
	"crypto/x509"
	"fmt"
	"testing"
	"time"
	"uuid"

	"github.com/globalsign/est"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/assemblers/tests"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type enrollBindFixture struct {
	dmsMgr      *tests.DMSManagerTestServer
	testServers *tests.TestServer
	// profile is the default issuance profile of the enrollment CA, which the DMS uses.
	profile  *models.IssuanceProfile
	enrollCA *models.CACertificate
	dms      *models.DMS
	estCli   est.Client
}

// newEnrollBindFixture builds a DMS with JIT registration and replaceable enrollment, plus an EST client
// authenticated with a bootstrap certificate.
func newEnrollBindFixture(t *testing.T) enrollBindFixture {
	t.Helper()
	ctx := context.Background()

	dmsMgr, testServers, err := StartDMSManagerServiceTestServer(t)
	require.NoError(t, err, "could not create DMS Manager test server")

	lifespanCADur, _ := models.ParseDuration("1y")
	issuanceDur, _ := models.ParseDuration("30d")
	profile, err := testServers.CA.Service.CreateIssuanceProfile(ctx, services.CreateIssuanceProfileInput{
		Profile: models.IssuanceProfile{
			Validity: models.Validity{Type: models.Duration, Duration: (models.TimeDuration)(issuanceDur)},
		},
	})
	require.NoError(t, err, "could not create issuance profile")

	createCA := func(cn string) *models.CACertificate {
		ca, err := testServers.CA.Service.CreateCA(ctx, services.CreateCAInput{
			KeyMetadata:  models.KeyMetadata{Type: models.KeyType(x509.ECDSA), Bits: 224},
			Subject:      models.Subject{CommonName: cn},
			CAExpiration: models.Validity{Type: models.Duration, Duration: (models.TimeDuration)(lifespanCADur)},
			ProfileID:    profile.ID,
			Metadata:     map[string]any{},
		})
		require.NoError(t, err, "could not create CA %s", cn)
		return ca
	}
	bootstrapCA := createCA("bootstrap-ca")
	enrollCA := createCA("enrollment-ca")

	dms, err := dmsMgr.Service.CreateDMS(ctx, services.CreateDMSInput{
		ID:       uuid.NewV7().String(),
		Name:     "TestDMS",
		Metadata: map[string]any{},
		Settings: models.DMSSettings{
			EnrollmentSettings: models.EnrollmentSettings{
				EnrollmentProtocol: models.EST,
				EnrollmentCA:       enrollCA.ID,
				EnrollmentOptionsESTRFC7030: models.EnrollmentOptionsESTRFC7030{
					AuthMode: models.ESTAuthModeClientCertificate,
					AuthOptionsMTLS: models.AuthOptionsClientCertificate{
						ChainLevelValidation: -1,
						ValidationCAs:        []string{bootstrapCA.ID},
					},
				},
				DeviceProvisionProfile: models.DeviceProvisionProfile{
					Icon:      "BiSolidCreditCardFront",
					IconColor: "#25ee32",
					Metadata:  map[string]any{},
					Tags:      []string{"test"},
				},
				RegistrationMode:            models.JITP,
				EnableReplaceableEnrollment: true,
				VerifyCSRSignature:          true,
			},
			ReEnrollmentSettings: models.ReEnrollmentSettings{
				ReEnrollmentOptionsESTRFC7030: models.EnrollmentOptionsESTRFC7030{
					AuthMode: models.ESTAuthModeClientCertificate,
				},
				ReEnrollmentDelta:           models.TimeDuration(24 * 365 * time.Hour),
				PreventiveReEnrollmentDelta: models.TimeDuration(time.Minute * 3),
				CriticalReEnrollmentDelta:   models.TimeDuration(time.Minute * 2),
			},
			CADistributionSettings: models.CADistributionSettings{
				IncludeLamassuSystemCA: true,
				IncludeEnrollmentCA:    true,
				ManagedCAs:             []string{},
			},
		},
	})
	require.NoError(t, err, "could not create DMS")

	bootKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
	bootCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "boot-cert"}, bootKey)
	bootCrt, err := testServers.CA.Service.SignCertificate(ctx, services.SignCertificateInput{
		CAID:              bootstrapCA.ID,
		CertRequest:       (*models.X509CertificateRequest)(bootCsr),
		IssuanceProfileID: bootstrapCA.ProfileID,
	})
	require.NoError(t, err, "could not sign bootstrap certificate")

	return enrollBindFixture{
		dmsMgr:      dmsMgr,
		testServers: testServers,
		profile:     profile,
		enrollCA:    enrollCA,
		dms:         dms,
		estCli: est.Client{
			Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
			AdditionalPathSegment: dms.ID,
			Certificates:          []*x509.Certificate{(*x509.Certificate)(bootCrt.Certificate)},
			PrivateKey:            bootKey,
			InsecureSkipVerify:    true,
		},
	}
}

// Binding rejects certificates whose CommonName does not identify the target device.
func TestBindIdentityToDeviceRejectsDifferentCertificateCN(t *testing.T) {
	ctx := context.Background()
	fx := newEnrollBindFixture(t)

	deviceID := fmt.Sprintf("device-%s", uuid.NewV7().String())
	_, err := fx.testServers.DeviceManager.Service.CreateDevice(ctx, services.CreateDeviceInput{
		ID:        deviceID,
		Alias:     deviceID,
		Tags:      []string{},
		Metadata:  map[string]any{},
		DMSID:     fx.dms.ID,
		Icon:      "BiSolidCreditCardFront",
		IconColor: "#25ee32",
	})
	require.NoError(t, err, "could not create device")

	key, _ := chelpers.GenerateECDSAKey(elliptic.P224())
	csr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: fmt.Sprintf("other-cn-%s", uuid.NewV7().String())}, key)
	crt, err := fx.testServers.CA.Service.SignCertificate(ctx, services.SignCertificateInput{
		CAID:              fx.enrollCA.ID,
		CertRequest:       (*models.X509CertificateRequest)(csr),
		IssuanceProfileID: fx.enrollCA.ProfileID,
	})
	require.NoError(t, err, "could not sign certificate")

	_, err = fx.dmsMgr.Service.BindIdentityToDevice(ctx, services.BindIdentityToDeviceInput{
		DeviceID:                deviceID,
		CertificateSerialNumber: crt.SerialNumber,
		BindMode:                models.DeviceEventTypeProvisioned,
	})
	require.ErrorIs(t, err, errs.ErrValidateBadRequest)

	device, err := fx.testServers.DeviceManager.Service.GetDeviceByID(ctx, services.GetDeviceByIDInput{ID: deviceID})
	require.NoError(t, err)
	require.Nil(t, device.IdentitySlot)
}

func TestESTRejectsDecommissionedDeviceBeforeSigning(t *testing.T) {
	ctx := context.Background()
	fx := newEnrollBindFixture(t)

	deviceID := "device-" + uuid.NewV7().String()
	_, err := fx.testServers.DeviceManager.Service.CreateDevice(ctx, services.CreateDeviceInput{
		ID:        deviceID,
		Alias:     deviceID,
		Tags:      []string{},
		Metadata:  map[string]any{},
		DMSID:     fx.dms.ID,
		Icon:      "BiSolidCreditCardFront",
		IconColor: "#25ee32",
	})
	require.NoError(t, err)
	device, err := fx.testServers.DeviceManager.Service.UpdateDeviceStatus(ctx, services.UpdateDeviceStatusInput{
		ID:        deviceID,
		NewStatus: models.DeviceDecommissioned,
	})
	require.NoError(t, err)
	require.Equal(t, models.DeviceDecommissioned, device.Status)

	key, err := chelpers.GenerateECDSAKey(elliptic.P224())
	require.NoError(t, err)
	csr, err := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, key)
	require.NoError(t, err)

	t.Run("Enroll", func(t *testing.T) {
		issuedBefore := countCertificatesIssuedBy(t, fx, fx.enrollCA.ID)
		crt, err := fx.estCli.Enroll(ctx, csr)
		assertEnrollmentDenied(t, err)
		assert.Nil(t, crt)
		assert.Equal(t, issuedBefore, countCertificatesIssuedBy(t, fx, fx.enrollCA.ID))
	})

	t.Run("Reenroll", func(t *testing.T) {
		// Use a valid client certificate to reach the device check with an empty identity slot.
		clientCert, err := fx.testServers.CA.Service.SignCertificate(ctx, services.SignCertificateInput{
			CAID:              fx.enrollCA.ID,
			CertRequest:       (*models.X509CertificateRequest)(csr),
			IssuanceProfileID: fx.enrollCA.ProfileID,
		})
		require.NoError(t, err)
		reenrollCli := fx.estCli
		reenrollCli.Certificates = []*x509.Certificate{(*x509.Certificate)(clientCert.Certificate)}
		reenrollCli.PrivateKey = key

		issuedBefore := countCertificatesIssuedBy(t, fx, fx.enrollCA.ID)
		crt, err := reenrollCli.Reenroll(ctx, csr)
		assertEnrollmentDenied(t, err)
		assert.Nil(t, crt)
		// A malformed CSR must receive the same signature error regardless of the device's status.
		badCSR, err := corruptCSR(csr)
		require.NoError(t, err)
		_, err = reenrollCli.Reenroll(ctx, badCSR)
		assert.ErrorContains(t, err, "invalid CSR signature")
		assert.Equal(t, issuedBefore, countCertificatesIssuedBy(t, fx, fx.enrollCA.ID))
	})
}

// A replaceable enrollment that fails must not revoke the certificate the device is currently using: there is no
// new certificate to replace it.
func TestEnrollFailedReplacementKeepsCurrentCertificateActive(t *testing.T) {
	ctx := context.Background()
	fx := newEnrollBindFixture(t)

	deviceID := fmt.Sprintf("device-%s", uuid.NewV7().String())
	key, _ := chelpers.GenerateECDSAKey(elliptic.P224())
	csr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, key)

	firstCrt, err := fx.estCli.Enroll(ctx, csr)
	require.NoError(t, err, "first enrollment should succeed")
	firstSN := helpers.SerialNumberToHexString(firstCrt.SerialNumber)

	// Make the next enrollment fail at signing, after the device check: the profile no longer accepts ECDSA keys.
	profile := *fx.profile
	profile.CryptoEnforcement = models.IssuanceProfileCryptoEnforcement{Enabled: true, AllowRSAKeys: true}
	_, err = fx.testServers.CA.Service.UpdateIssuanceProfile(ctx, services.UpdateIssuanceProfileInput{Profile: profile})
	require.NoError(t, err, "could not update issuance profile")

	_, err = fx.estCli.Enroll(ctx, csr)
	require.Error(t, err, "second enrollment should fail")

	current, err := fx.testServers.CA.Service.GetCertificateBySerialNumber(ctx, services.GetCertificatesBySerialNumberInput{
		SerialNumber: firstSN,
	})
	require.NoError(t, err)
	assert.Equal(t, models.StatusActive, current.Status, "current certificate must stay active when the replacement fails")

	device, err := fx.testServers.DeviceManager.Service.GetDeviceByID(ctx, services.GetDeviceByIDInput{ID: deviceID})
	require.NoError(t, err)
	require.NotNil(t, device.IdentitySlot)
	assert.Equal(t, firstSN, device.IdentitySlot.Secrets[device.IdentitySlot.ActiveVersion])
}

// A legacy binding can name a different device in its CN. Its explicit owner
// must not lose the certificate when another device's slot lists the serial.
func TestESTPreservesCertificateAttachedToAnotherDevice(t *testing.T) {
	ctx := context.Background()
	fx := newEnrollBindFixture(t)
	deviceID := "device-" + uuid.NewV7().String()
	key, err := chelpers.GenerateECDSAKey(elliptic.P224())
	require.NoError(t, err)
	csr, err := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, key)
	require.NoError(t, err)
	crt, err := fx.estCli.Enroll(ctx, csr)
	require.NoError(t, err)
	sn := helpers.SerialNumberToHexString(crt.SerialNumber)
	ca := fx.testServers.CA.Service
	_, err = ca.UpdateCertificateMetadata(ctx, services.UpdateCertificateMetadataInput{
		SerialNumber: sn,
		Patches: chelpers.NewPatchBuilder().
			Replace(chelpers.JSONPointerBuilder(models.DMSAttachedToDeviceKey, "device_id"), "another-device").
			Build(),
	})
	require.NoError(t, err)
	issued := countIssuedCertificates(t, fx.testServers, fx.enrollCA.ID)

	renew := fx.estCli
	renew.Certificates = []*x509.Certificate{crt}
	renew.PrivateKey = key
	_, err = renew.Reenroll(ctx, csr)
	assertEnrollmentDenied(t, err)
	_, err = fx.estCli.Enroll(ctx, csr)
	assertEnrollmentDenied(t, err)
	_, err = fx.dmsMgr.Service.BindIdentityToDevice(ctx, services.BindIdentityToDeviceInput{
		DeviceID: deviceID, CertificateSerialNumber: sn, BindMode: models.DeviceEventTypeReProvisioned,
	})
	assert.ErrorIs(t, err, errs.ErrValidateBadRequest)
	assert.Equal(t, issued, countIssuedCertificates(t, fx.testServers, fx.enrollCA.ID))
	stored, err := ca.GetCertificateBySerialNumber(ctx, services.GetCertificatesBySerialNumberInput{SerialNumber: sn})
	require.NoError(t, err)
	assert.Equal(t, models.StatusActive, stored.Status)
	var owner models.CAAttachedToDevice
	_, err = helpers.GetMetadataToStruct(stored.Metadata, models.DMSAttachedToDeviceKey, &owner)
	require.NoError(t, err)
	assert.Equal(t, "another-device", owner.DeviceID)
}

func TestESTReenrollRequiresOwningDMSAndCurrentIdentity(t *testing.T) {
	ctx := context.Background()
	fx := newEnrollBindFixture(t)
	deviceID := "device-" + uuid.NewV7().String()
	key, err := chelpers.GenerateECDSAKey(elliptic.P224())
	require.NoError(t, err)
	csr, err := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, key)
	require.NoError(t, err)
	crt, err := fx.estCli.Enroll(ctx, csr)
	require.NoError(t, err)
	issued := countIssuedCertificates(t, fx.testServers, fx.enrollCA.ID)
	client := fx.estCli
	client.Certificates = []*x509.Certificate{crt}
	client.PrivateKey = key

	// Both DMSs trust the same CA, but only one owns this device.
	other, err := fx.dmsMgr.Service.CreateDMS(ctx, services.CreateDMSInput{
		ID: uuid.NewV7().String(), Name: "Other", Metadata: map[string]any{}, Settings: fx.dms.Settings,
	})
	require.NoError(t, err)
	client.AdditionalPathSegment = other.ID
	_, err = client.Reenroll(ctx, csr)
	assertEnrollmentDenied(t, err)
	stored, err := fx.testServers.CA.Service.GetCertificateBySerialNumber(ctx, services.GetCertificatesBySerialNumberInput{
		SerialNumber: helpers.SerialNumberToHexString(crt.SerialNumber),
	})
	require.NoError(t, err)
	assert.Contains(t, stored.Metadata, models.DMSAttachedToDeviceKey)
	assert.Equal(t, models.StatusActive, stored.Status)

	// A stale slot after deletion of its certificate also denies renewal.
	_, err = fx.testServers.DeviceManager.Service.UpdateDeviceIdentitySlot(ctx, services.UpdateDeviceIdentitySlotInput{
		ID: deviceID, Slot: models.Slot[string]{Status: models.SlotActive, SecretType: models.X509SlotProfileType, Secrets: map[int]string{0: "deadbeef"}},
	})
	require.NoError(t, err)
	client.AdditionalPathSegment = fx.dms.ID
	_, err = client.Reenroll(ctx, csr)
	assertEnrollmentDenied(t, err)
	assert.Equal(t, issued, countIssuedCertificates(t, fx.testServers, fx.enrollCA.ID))
}
