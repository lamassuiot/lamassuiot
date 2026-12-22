package devicemanager

import (
	"context"
	"crypto/elliptic"
	"crypto/x509"
	"errors"
	"fmt"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"golang.org/x/crypto/ocsp"
	"uuid"
)

// Decommissioning a device whose identity certificate the device does not verifiably own must fail instead of
// silently leaving the certificate valid: an active one would keep the retired device with a usable identity, and
// a held one would come back when its CA hold is released. The operator verifies the ownership metadata and retries.
func TestDecommissionOfADeviceWhoseCertificateOwnershipCannotBeVerifiedFails(t *testing.T) {
	ctx := context.Background()
	dmgr, testServer, err := StartDeviceManagerServiceTestServer(t)
	if err != nil {
		t.Fatalf("could not create Device Manager test server: %s", err)
	}

	lifespan, _ := models.ParseDuration("1y")
	issuance, _ := models.ParseDuration("30d")
	profile, err := testServer.CA.Service.CreateIssuanceProfile(ctx, services.CreateIssuanceProfileInput{
		Profile: models.IssuanceProfile{Validity: models.Validity{Type: models.Duration, Duration: (models.TimeDuration)(issuance)}},
	})
	if err != nil {
		t.Fatalf("could not create issuance profile: %s", err)
	}

	enrollCA, err := testServer.CA.Service.CreateCA(ctx, services.CreateCAInput{
		KeyMetadata:  models.KeyMetadata{Type: models.KeyType(x509.ECDSA), Bits: 224},
		Subject:      models.Subject{CommonName: "enrollment-ca"},
		CAExpiration: models.Validity{Type: models.Duration, Duration: (models.TimeDuration)(lifespan)},
		ProfileID:    profile.ID,
		Metadata:     map[string]any{},
	})
	if err != nil {
		t.Fatalf("could not create CA: %s", err)
	}

	// A device whose identity certificate was signed for a different CommonName, without attachment metadata:
	// its ownership by the device cannot be verified.
	deviceID := fmt.Sprintf("unattributable-%s", uuid.NewV7().String())
	if _, err = dmgr.Service.CreateDevice(ctx, services.CreateDeviceInput{
		ID:        deviceID,
		Alias:     deviceID,
		Tags:      []string{},
		Metadata:  map[string]any{},
		DMSID:     "test",
		Icon:      "test",
		IconColor: "#000000",
	}); err != nil {
		t.Fatalf("could not create device: %s", err)
	}

	key, _ := helpers.GenerateECDSAKey(elliptic.P224())
	csr, _ := helpers.GenerateCertificateRequest(models.Subject{CommonName: "another-device"}, key)
	crt, err := testServer.CA.Service.SignCertificate(ctx, services.SignCertificateInput{
		CAID:              enrollCA.ID,
		CertRequest:       (*models.X509CertificateRequest)(csr),
		IssuanceProfileID: enrollCA.ProfileID,
	})
	if err != nil {
		t.Fatalf("could not sign certificate: %s", err)
	}

	if _, err = dmgr.Service.UpdateDeviceIdentitySlot(ctx, services.UpdateDeviceIdentitySlotInput{
		ID: deviceID,
		Slot: models.Slot[string]{
			Status:        models.SlotActive,
			ActiveVersion: 0,
			SecretType:    models.X509SlotProfileType,
			Secrets:       map[int]string{0: crt.SerialNumber},
		},
	}); err != nil {
		t.Fatalf("could not bind the identity slot: %s", err)
	}

	assertDecommissionIsRejected := func(stage string) {
		t.Helper()
		if _, err = dmgr.HttpDeviceManagerSDK.UpdateDeviceStatus(ctx, services.UpdateDeviceStatusInput{ID: deviceID, NewStatus: models.DeviceDecommissioned}); !errors.Is(err, errs.ErrDeviceInvalidStatus) {
			t.Fatalf("%s: expected ErrDeviceInvalidStatus, got %v", stage, err)
		}

		dev, err := dmgr.Service.GetDeviceByID(ctx, services.GetDeviceByIDInput{ID: deviceID})
		if err != nil {
			t.Fatalf("%s: could not get device: %s", stage, err)
		}
		if dev.Status != models.DeviceActive {
			t.Fatalf("%s: the rejected decommission must leave the device as it was, got status %s", stage, dev.Status)
		}
	}

	// With the certificate active, decommissioning it would leave the retired device with a valid identity.
	assertDecommissionIsRejected("active certificate")

	held, err := testServer.CA.Service.GetCertificateBySerialNumber(ctx, services.GetCertificatesBySerialNumberInput{SerialNumber: crt.SerialNumber})
	if err != nil {
		t.Fatalf("could not get certificate: %s", err)
	}
	if held.Status != models.StatusActive {
		t.Fatalf("the certificate must stay valid after the rejected decommission, got status %s", held.Status)
	}

	// The hold of its CA puts the certificate on hold. Releasing it would reactivate the certificate: the
	// decommission must still be rejected, so the retired device never keeps an identity the release can re-arm.
	if _, err = testServer.CA.Service.UpdateCAStatus(ctx, services.UpdateCAStatusInput{
		CAID:             enrollCA.ID,
		Status:           models.StatusRevoked,
		RevocationReason: ocsp.CertificateHold,
	}); err != nil {
		t.Fatalf("could not put the CA on hold: %s", err)
	}
	assertDecommissionIsRejected("held certificate")

	if _, err = testServer.CA.Service.UpdateCAStatus(ctx, services.UpdateCAStatusInput{CAID: enrollCA.ID, Status: models.StatusActive}); err != nil {
		t.Fatalf("could not release the CA hold: %s", err)
	}

	released, err := testServer.CA.Service.GetCertificateBySerialNumber(ctx, services.GetCertificatesBySerialNumberInput{SerialNumber: crt.SerialNumber})
	if err != nil {
		t.Fatalf("could not get certificate: %s", err)
	}
	if released.Status != models.StatusActive {
		t.Fatalf("the device was never retired, so the CA release must reactivate its certificate, got status %s", released.Status)
	}
}
