package dmsmanager

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"github.com/gin-gonic/gin"
	"github.com/globalsign/est"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/assemblers/tests"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ocsp"
)

const dmsID = "1234-5678"

// countIssuedCertificates returns how many certificates the CA caID has issued.
func countIssuedCertificates(t *testing.T, testServers *tests.TestServer, caID string) int {
	t.Helper()
	count := 0
	_, err := testServers.CA.Service.GetCertificatesByCA(context.Background(), services.GetCertificatesByCAInput{
		CAID: caID,
		ListInput: resources.ListInput[models.Certificate]{
			ExhaustiveRun: true,
			ApplyFunc:     func(models.Certificate) { count++ },
		},
	})
	if err != nil {
		t.Fatalf("could not list certificates of CA %s: %s", caID, err)
	}
	return count
}

func TestCreateDMS(t *testing.T) {
	dmsMgr, _, err := StartDMSManagerServiceTestServer(t)
	if err != nil {
		t.Fatalf("could not create DMS Manager test server: %s", err)
	}

	dmsSample := services.CreateDMSInput{
		ID:   dmsID,
		Name: "MyIotFleet",
	}
	dms, err := dmsMgr.HttpDeviceManagerSDK.CreateDMS(context.Background(), dmsSample)
	if err != nil {
		t.Fatalf("could not create DMS: %s", err)
	}

	checkDMS(t, dms, dmsSample)
	_, err = dmsMgr.Service.CreateDMS(context.Background(), dmsSample)
	if err == nil {
		t.Fatalf("duplicate dms creation should fail")
	}

	dmsFromDB, err := dmsMgr.Service.GetDMSByID(context.Background(), services.GetDMSByIDInput{ID: dmsSample.ID})
	if err != nil {
		t.Fatalf("could not get DMS by ID: %s", err)
	}
	checkDMS(t, dmsFromDB, dmsSample)
}

func TestCreateDMSDuplicateIDReturnsConflict(t *testing.T) {
	dmsMgr, _, err := StartDMSManagerServiceTestServer(t)
	if err != nil {
		t.Fatalf("could not create DMS Manager test server: %s", err)
	}

	dmsSample := services.CreateDMSInput{ID: dmsID, Name: "MyIotFleet"}
	if _, err := dmsMgr.HttpDeviceManagerSDK.CreateDMS(context.Background(), dmsSample); err != nil {
		t.Fatalf("could not create DMS: %s", err)
	}

	// The SDK returns the known error only when the response is a 409 with the matching body.
	_, err = dmsMgr.HttpDeviceManagerSDK.CreateDMS(context.Background(), dmsSample)
	assert.ErrorIs(t, err, errs.ErrDMSAlreadyExists)
}

func TestUpdateDMS(t *testing.T) {
	dmsMgr, _, err := StartDMSManagerServiceTestServer(t)
	if err != nil {
		t.Fatalf("could not create DMS Manager test server: %s", err)
	}

	dmsSample := services.CreateDMSInput{
		ID:   dmsID,
		Name: "MyIotFleet",
	}
	dms, err := dmsMgr.HttpDeviceManagerSDK.CreateDMS(context.Background(), dmsSample)
	if err != nil {
		t.Fatalf("could not create DMS: %s", err)
	}
	assert.Equal(t, dms.Name, dmsSample.Name)

	dms.Name = "MyIotFleet2"

	_, err = dmsMgr.Service.UpdateDMS(context.Background(), services.UpdateDMSInput{ID: dms.ID, Name: dms.Name, Metadata: dms.Metadata, Settings: &dms.Settings})
	if err != nil {
		t.Fatalf("could not update DMS: %s", err)
	}

	dmsFromDB, err := dmsMgr.Service.GetDMSByID(context.Background(), services.GetDMSByIDInput{ID: dmsSample.ID})
	if err != nil {
		t.Fatalf("could not get DMS by ID: %s", err)
	}

	assert.Equal(t, dms.Name, dmsFromDB.Name)
}

func TestUpdateDMSRejectsNilSettings(t *testing.T) {
	dmsMgr, _, err := StartDMSManagerServiceTestServer(t)
	if err != nil {
		t.Fatalf("could not create DMS Manager test server: %s", err)
	}

	dms, err := dmsMgr.HttpDeviceManagerSDK.CreateDMS(context.Background(), services.CreateDMSInput{ID: dmsID, Name: "MyIotFleet"})
	if err != nil {
		t.Fatalf("could not create DMS: %s", err)
	}

	_, err = dmsMgr.Service.UpdateDMS(context.Background(), services.UpdateDMSInput{ID: dms.ID, Name: "renamed"})
	assert.ErrorIs(t, err, errs.ErrValidateBadRequest)

	dmsFromDB, err := dmsMgr.Service.GetDMSByID(context.Background(), services.GetDMSByIDInput{ID: dms.ID})
	if err != nil {
		t.Fatalf("could not get DMS by ID: %s", err)
	}
	assert.Equal(t, dms.Name, dmsFromDB.Name)
	assert.Equal(t, dms.Settings, dmsFromDB.Settings)
}

func TestCreateDMSWebhookConfig(t *testing.T) {
	dmsMgr, _, err := StartDMSManagerServiceTestServer(t)
	if err != nil {
		t.Fatalf("could not create DMS Manager test server: %s", err)
	}

	createDMS := func(id, webhookConfig string) *http.Response {
		body := fmt.Sprintf(`{"id":%q,"name":"Webhook DMS","settings":{"enrollment_settings":{"est_rfc7030_settings":{"auth_mode":"EXTERNAL_WEBHOOK","external_webhook_settings":{"name":"hook","url":"https://example.com","method":"POST","config":%s}}}}}`, id, webhookConfig)
		resp, err := tests.NewTestHTTPClientInsecure().Post(fmt.Sprintf("https://127.0.0.1:%d/v1/dms", dmsMgr.Port), "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatalf("could not call create DMS: %s", err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		return resp
	}

	t.Run("rejects file references", func(t *testing.T) {
		resp := createDMS("file-webhook", `{"auth_mode":"mtls","mtls_options":{"cert_file":"/certs/client.crt","key_file":"/certs/client.key"}}`)
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
		respBody, _ := io.ReadAll(resp.Body)
		assert.Contains(t, string(respBody), "must not reference files")

		_, err := dmsMgr.Service.GetDMSByID(context.Background(), services.GetDMSByIDInput{ID: "file-webhook"})
		assert.Error(t, err)
	})
}

func TestUpdateDMSMetadata(t *testing.T) {
	dmsMgr, _, err := StartDMSManagerServiceTestServer(t)
	if err != nil {
		t.Fatalf("could not create DMS Manager test server: %s", err)
	}

	dmsUpdMeta := map[string]any{
		"test":    "test",
		"lamassu": "lamassu",
		"arr":     []any{"test", "test2"},
	}
	dmsSample := services.CreateDMSInput{
		ID:       dmsID,
		Name:     "MyIotFleet",
		Metadata: map[string]any{"test": "test"},
	}

	dms, err := dmsMgr.HttpDeviceManagerSDK.CreateDMS(context.Background(), dmsSample)
	if err != nil {
		t.Fatalf("could not create DMS: %s", err)
	}
	assert.Equal(t, dms.Name, dmsSample.Name)

	var testcases = []struct {
		name        string
		run         func() (*models.DMS, error)
		resultCheck func(dms *models.DMS, err error)
	}{
		{
			name: "OK",
			run: func() (*models.DMS, error) {

				dms, err := dmsMgr.Service.UpdateDMSMetadata(context.Background(), services.UpdateDMSMetadataInput{
					ID: dmsID,
					Patches: chelpers.NewPatchBuilder().
						Add(chelpers.JSONPointerBuilder(), dmsUpdMeta).
						Build(),
				})
				if err != nil {
					t.Fatalf("could not retrieve a device: %s", err)
				}
				return dms, nil
			},
			resultCheck: func(dms *models.DMS, err error) {
				for key, value := range dms.Metadata {
					if val, ok := dmsUpdMeta[key]; !ok || !reflect.DeepEqual(val, value) {
						t.Fatalf("the dms's metadata is not correct: %s != %s", val, value)
					}
				}
			},
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			tc.resultCheck(tc.run())
		})
	}
}

func TestDeleteDMS(t *testing.T) {

	testcases := []struct {
		name        string
		setup       func(dmsMgr *tests.DMSManagerTestServer)
		resultCheck func(dmsMgr *tests.DMSManagerTestServer, err error)
	}{
		{
			name: "OK",
			setup: func(dmsMgr *tests.DMSManagerTestServer) {
				dmsSample := services.CreateDMSInput{
					ID:   dmsID,
					Name: "MyIotFleet",
				}
				dms, err := dmsMgr.HttpDeviceManagerSDK.CreateDMS(context.Background(), dmsSample)
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}
				assert.Equal(t, dms.Name, dmsSample.Name)
			},
			resultCheck: func(dmsMgr *tests.DMSManagerTestServer, err error) {
				if err != nil {
					t.Fatalf("could not delete DMS: %s", err)
				}

				_, err = dmsMgr.Service.GetDMSByID(context.Background(), services.GetDMSByIDInput{ID: dmsID})
				if err == nil {
					t.Fatalf("Get DMS by ID should fail")
				}

				assert.ErrorIs(t, err, errs.ErrDMSNotFound)
			},
		},
		{
			name:  "Error - DMS not found",
			setup: func(dmsMgr *tests.DMSManagerTestServer) {},
			resultCheck: func(dmsMgr *tests.DMSManagerTestServer, err error) {
				if err == nil {
					t.Fatalf("Delete DMS should fail")
				}

				assert.ErrorIs(t, err, errs.ErrDMSNotFound)
			},
		},
	}
	for _, tc := range testcases {

		t.Run(tc.name, func(t *testing.T) {

			dmsMgr, _, err := StartDMSManagerServiceTestServer(t)
			if err != nil {
				t.Fatalf("could not create DMS Manager test server: %s", err)
			}

			tc.setup(dmsMgr)

			err = dmsMgr.Service.DeleteDMS(context.Background(), services.DeleteDMSInput{ID: dmsID})

			tc.resultCheck(dmsMgr, err)
		})
	}
}

func TestUpdateMissingDMSShouldFail(t *testing.T) {
	dmsMgr, _, err := StartDMSManagerServiceTestServer(t)
	if err != nil {
		t.Fatalf("could not create DMS Manager test server: %s", err)
	}

	dmsSample := models.DMS{
		ID:   dmsID,
		Name: "MyIotFleet",
	}

	_, err = dmsMgr.Service.UpdateDMS(context.Background(), services.UpdateDMSInput{ID: dmsSample.ID, Name: dmsSample.Name, Metadata: dmsSample.Metadata, Settings: &dmsSample.Settings})
	if err == nil {
		t.Fatalf("Update DMS should fail")
	}

	assert.ErrorIs(t, err, errs.ErrDMSNotFound)
}

// The DMS to update is the one in the URL path (the one authz evaluates); an `id`
// or any other server-managed field in the body must never be honoured.
func TestUpdateDMSIgnoresBodyID(t *testing.T) {
	dmsMgr, _, err := StartDMSManagerServiceTestServer(t)
	if err != nil {
		t.Fatalf("could not create DMS Manager test server: %s", err)
	}

	ctx := context.Background()
	for _, id := range []string{"dms-a", "dms-b"} {
		if _, err = dmsMgr.Service.CreateDMS(ctx, services.CreateDMSInput{ID: id, Name: "original-" + id}); err != nil {
			t.Fatalf("could not create DMS %s: %s", id, err)
		}
	}

	dmsABefore, err := dmsMgr.Service.GetDMSByID(ctx, services.GetDMSByIDInput{ID: "dms-a"})
	if err != nil {
		t.Fatalf("could not get DMS dms-a: %s", err)
	}
	dmsBBefore, err := dmsMgr.Service.GetDMSByID(ctx, services.GetDMSByIDInput{ID: "dms-b"})
	if err != nil {
		t.Fatalf("could not get DMS dms-b: %s", err)
	}

	body := `{"id":"dms-b","name":"hijacked","settings":{},"creation_ts":"2001-01-01T00:00:00Z"}`
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, fmt.Sprintf("https://127.0.0.1:%d/v1/dms/dms-a", dmsMgr.Port), strings.NewReader(body))
	if err != nil {
		t.Fatalf("could not build request: %s", err)
	}
	req.Header.Set("Content-Type", "application/json")

	res, err := tests.NewTestHTTPClientInsecure().Do(req)
	if err != nil {
		t.Fatalf("PUT failed: %s", err)
	}
	res.Body.Close()
	assert.Equal(t, http.StatusOK, res.StatusCode)

	dmsA, err := dmsMgr.Service.GetDMSByID(ctx, services.GetDMSByIDInput{ID: "dms-a"})
	if err != nil {
		t.Fatalf("could not get DMS dms-a: %s", err)
	}
	assert.Equal(t, "hijacked", dmsA.Name, "the DMS in the URL must be the one updated")
	assert.Equal(t, dmsABefore.CreationDate, dmsA.CreationDate, "server-managed fields in the body must be ignored")

	dmsBAfter, err := dmsMgr.Service.GetDMSByID(ctx, services.GetDMSByIDInput{ID: "dms-b"})
	if err != nil {
		t.Fatalf("could not get DMS dms-b: %s", err)
	}
	assert.Equal(t, dmsBBefore, dmsBAfter, "the DMS in the body must not be touched")
	assert.Equal(t, dmsBBefore.CreationDate, dmsBAfter.CreationDate)
}

func TestUpdateDMSRejectsIncompleteBody(t *testing.T) {
	dmsMgr, _, err := StartDMSManagerServiceTestServer(t)
	if err != nil {
		t.Fatalf("could not create DMS Manager test server: %s", err)
	}

	ctx := context.Background()
	if _, err = dmsMgr.Service.CreateDMS(ctx, services.CreateDMSInput{ID: "dms-a", Name: "original"}); err != nil {
		t.Fatalf("could not create DMS: %s", err)
	}
	before, err := dmsMgr.Service.GetDMSByID(ctx, services.GetDMSByIDInput{ID: "dms-a"})
	if err != nil {
		t.Fatalf("could not get DMS: %s", err)
	}

	for name, body := range map[string]string{
		"empty body":       `{}`,
		"missing settings": `{"name":"renamed"}`,
		"missing name":     `{"settings":{}}`,
	} {
		t.Run(name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(ctx, http.MethodPut, fmt.Sprintf("https://127.0.0.1:%d/v1/dms/dms-a", dmsMgr.Port), strings.NewReader(body))
			if err != nil {
				t.Fatalf("could not build request: %s", err)
			}
			req.Header.Set("Content-Type", "application/json")

			res, err := tests.NewTestHTTPClientInsecure().Do(req)
			if err != nil {
				t.Fatalf("PUT failed: %s", err)
			}
			res.Body.Close()
			assert.Equal(t, http.StatusBadRequest, res.StatusCode)

			after, err := dmsMgr.Service.GetDMSByID(ctx, services.GetDMSByIDInput{ID: "dms-a"})
			if err != nil {
				t.Fatalf("could not get DMS: %s", err)
			}
			assert.Equal(t, before, after, "a rejected update must not modify the DMS")
		})
	}
}

func TestUpdateDMSMetadataSemantics(t *testing.T) {
	dmsMgr, _, err := StartDMSManagerServiceTestServer(t)
	if err != nil {
		t.Fatalf("could not create DMS Manager test server: %s", err)
	}

	ctx := context.Background()
	if _, err = dmsMgr.Service.CreateDMS(ctx, services.CreateDMSInput{ID: "dms-a", Name: "original", Metadata: map[string]any{"k": "v"}}); err != nil {
		t.Fatalf("could not create DMS: %s", err)
	}

	put := func(body string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, fmt.Sprintf("https://127.0.0.1:%d/v1/dms/dms-a", dmsMgr.Port), strings.NewReader(body))
		if err != nil {
			t.Fatalf("could not build request: %s", err)
		}
		req.Header.Set("Content-Type", "application/json")
		res, err := tests.NewTestHTTPClientInsecure().Do(req)
		if err != nil {
			t.Fatalf("PUT failed: %s", err)
		}
		res.Body.Close()
		assert.Equal(t, http.StatusOK, res.StatusCode)
	}

	put(`{"name":"renamed","settings":{}}`)
	dms, err := dmsMgr.Service.GetDMSByID(ctx, services.GetDMSByIDInput{ID: "dms-a"})
	if err != nil {
		t.Fatalf("could not get DMS: %s", err)
	}
	assert.Equal(t, "renamed", dms.Name)
	assert.Equal(t, map[string]any{"k": "v"}, dms.Metadata, "omitted metadata must keep the stored one")

	put(`{"name":"renamed","settings":{},"metadata":{}}`)
	dms, err = dmsMgr.Service.GetDMSByID(ctx, services.GetDMSByIDInput{ID: "dms-a"})
	if err != nil {
		t.Fatalf("could not get DMS: %s", err)
	}
	assert.Empty(t, dms.Metadata, "an empty metadata object must clear it")
}

func TestGetMissingDMSShouldFail(t *testing.T) {
	dmsMgr, _, err := StartDMSManagerServiceTestServer(t)
	if err != nil {
		t.Fatalf("could not create DMS Manager test server: %s", err)
	}

	_, err = dmsMgr.Service.GetDMSByID(context.Background(), services.GetDMSByIDInput{ID: dmsID})
	if err == nil {
		t.Fatalf("Get DMS by ID should fail")
	}

	assert.ErrorIs(t, err, errs.ErrDMSNotFound)
}

// A retired device must be indistinguishable from other enrollment refusals.
func assertEnrollmentDenied(t *testing.T, err error) {
	t.Helper()
	var refusal est.Error
	if assert.ErrorAs(t, err, &refusal) {
		assert.Equal(t, http.StatusConflict, refusal.StatusCode())
		assert.JSONEq(t, `{"err":"enrollment denied"}`, refusal.Error())
	}
}

func TestESTEnroll(t *testing.T) {
	// t.Parallel()
	ctx := context.Background()

	dmsMgr, testServers, err := StartDMSManagerServiceTestServer(t)
	if err != nil {
		t.Fatalf("could not create DMS Manager test server: %s", err)
	}

	createCA := func(name string, lifespan string, issuance string) (*models.CACertificate, error) {
		lifespanCABootDur, _ := models.ParseDuration(lifespan)
		issuanceCABootDur, _ := models.ParseDuration(issuance)

		profile, err := testServers.CA.Service.CreateIssuanceProfile(ctx, services.CreateIssuanceProfileInput{
			Profile: models.IssuanceProfile{
				Validity: models.Validity{Type: models.Duration, Duration: (models.TimeDuration)(issuanceCABootDur)},
			},
		})
		if err != nil {
			t.Fatalf("could not create issuance profile: %s", err)
		}

		return testServers.CA.Service.CreateCA(ctx, services.CreateCAInput{
			KeyMetadata:  models.KeyMetadata{Type: models.KeyType(x509.ECDSA), Bits: 224},
			Subject:      models.Subject{CommonName: name},
			CAExpiration: models.Validity{Type: models.Duration, Duration: (models.TimeDuration)(lifespanCABootDur)},
			ProfileID:    profile.ID,
			Metadata:     map[string]any{},
		})
	}

	createDMS := func(modifier func(in *services.CreateDMSInput)) (*models.DMS, error) {
		input := services.CreateDMSInput{
			ID:       uuid.NewV7().String(),
			Name:     "MyIotFleet",
			Metadata: map[string]any{},
			Settings: models.DMSSettings{
				EnrollmentSettings: models.EnrollmentSettings{
					EnrollmentProtocol: models.EST,
					EnrollmentOptionsESTRFC7030: models.EnrollmentOptionsESTRFC7030{
						AuthMode: models.ESTAuthModeClientCertificate,
						AuthOptionsMTLS: models.AuthOptionsClientCertificate{
							ChainLevelValidation: -1,
							ValidationCAs:        []string{},
						},
					},
					DeviceProvisionProfile: models.DeviceProvisionProfile{
						Icon:      "BiSolidCreditCardFront",
						IconColor: "#25ee32-#222222",
						Metadata:  map[string]any{},
						Tags:      []string{"iot", "testdms", "cloud"},
					},
					RegistrationMode:            models.JITP,
					EnableReplaceableEnrollment: true,
					VerifyCSRSignature:          true,
				},
				ReEnrollmentSettings: models.ReEnrollmentSettings{
					ReEnrollmentDelta:           models.TimeDuration(time.Hour),
					EnableExpiredRenewal:        true,
					PreventiveReEnrollmentDelta: models.TimeDuration(time.Minute * 3),
					CriticalReEnrollmentDelta:   models.TimeDuration(time.Minute * 2),
				},
				CADistributionSettings: models.CADistributionSettings{
					IncludeLamassuSystemCA: true,
					IncludeEnrollmentCA:    true,
					ManagedCAs:             []string{},
				},
			},
		}

		modifier(&input)

		return dmsMgr.Service.CreateDMS(context.Background(), input)
	}

	var testcases = []struct {
		name        string
		run         func() (caCert *x509.Certificate, cert *x509.Certificate, key any, err error)
		resultCheck func(caCert *x509.Certificate, cert *x509.Certificate, key any, err error)
	}{
		{
			name: "OK/ECDSA",
			run: func() (caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				bootstrapCA, err := createCA("boot", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create bootstrap CA: %s", err)
				}

				enrollCA, err := createCA("enroll", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create Enrollment CA: %s", err)
				}

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = []string{
						bootstrapCA.ID,
					}
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				bootKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				bootCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "boot-cert"}, bootKey)
				bootCrt, err := testServers.CA.Service.SignCertificate(context.Background(), services.SignCertificateInput{
					CAID:              bootstrapCA.ID,
					CertRequest:       (*models.X509CertificateRequest)(bootCsr),
					IssuanceProfileID: bootstrapCA.ProfileID,
				})
				if err != nil {
					t.Fatalf("could not sign Bootstrap Certificate: %s", err)
				}

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{(*x509.Certificate)(bootCrt.Certificate)},
					PrivateKey:            bootKey,
					InsecureSkipVerify:    true,
				}

				deviceID := fmt.Sprintf("enrolled-device-%s", uuid.NewV7().String())
				enrollKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, enrollKey)

				enrollCRT, err := estCli.Enroll(context.Background(), enrollCSR)
				if err != nil {
					t.Fatalf("unexpected error while enrolling: %s", err)
				}

				return (*x509.Certificate)(enrollCA.Certificate.Certificate), enrollCRT, enrollKey, nil
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err != nil {
					t.Fatalf("unexpected error: %s", err)
				}

				priv, ok := key.(*ecdsa.PrivateKey)
				if !ok {
					t.Fatalf("could not cast priv key into ECDSA")
				}

				valid, err := chelpers.ValidateCertAndPrivKey(cert, nil, priv)
				if err != nil {
					t.Fatalf("could not validate cert and key. Got error: %s", err)
				}

				if !valid {
					t.Fatalf("private key does not match public key")
				}

				if err = helpers.ValidateCertificate(caCert, cert, true); err != nil {
					t.Fatalf("could not validate certificate with CA: %s", err)
				}
			},
		},
		{
			name: "OK/RSA",
			run: func() (caCert, cert *x509.Certificate, key any, err error) {
				bootstrapCA, err := createCA("boot", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create bootstrap CA: %s", err)
				}

				enrollCA, err := createCA("enroll", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create Enrollment CA: %s", err)
				}

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = []string{
						bootstrapCA.ID,
					}
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				bootKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				bootCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "boot-cert"}, bootKey)
				bootCrt, err := testServers.CA.Service.SignCertificate(context.Background(), services.SignCertificateInput{
					CAID:              bootstrapCA.ID,
					CertRequest:       (*models.X509CertificateRequest)(bootCsr),
					IssuanceProfileID: bootstrapCA.ProfileID,
				})
				if err != nil {
					t.Fatalf("could not sign Bootstrap Certificate: %s", err)
				}

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{(*x509.Certificate)(bootCrt.Certificate)},
					PrivateKey:            bootKey,
					InsecureSkipVerify:    true,
				}

				deviceID := fmt.Sprintf("enrolled-device-%s", uuid.NewV7().String())
				enrollKey, _ := chelpers.GenerateRSAKey(2048)
				enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, enrollKey)

				enrollCRT, err := estCli.Enroll(context.Background(), enrollCSR)
				if err != nil {
					t.Fatalf("unexpected error while enrolling: %s", err)
				}

				return (*x509.Certificate)(enrollCA.Certificate.Certificate), enrollCRT, enrollKey, nil
			},
			resultCheck: func(caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				if err != nil {
					t.Fatalf("unexpected error: %s", err)
				}

				priv, ok := key.(*rsa.PrivateKey)
				if !ok {
					t.Fatal("could not cast priv key into RSA")
				}

				valid, err := chelpers.ValidateCertAndPrivKey(cert, priv, nil)
				if err != nil {
					t.Fatalf("could not validate cert and key. Got error: %s", err)
				}

				if !valid {
					t.Fatalf("private key does not match public key")
				}

				if err = helpers.ValidateCertificate(caCert, cert, true); err != nil {
					t.Fatalf("could not validate certificate with CA: %s", err)
				}
			},
		},
		{
			name: "OK/PreRegistration",
			run: func() (caCert, cert *x509.Certificate, key any, err error) {
				bootstrapCA, err := createCA("boot", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create bootstrap CA: %s", err)
				}

				enrollCA, err := createCA("enroll", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create Enrollment CA: %s", err)
				}

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.EnrollmentSettings.RegistrationMode = models.PreRegistration
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = []string{
						bootstrapCA.ID,
					}
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				bootKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				bootCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "boot-cert"}, bootKey)
				bootCrt, err := testServers.CA.Service.SignCertificate(context.Background(), services.SignCertificateInput{
					CAID:              bootstrapCA.ID,
					CertRequest:       (*models.X509CertificateRequest)(bootCsr),
					IssuanceProfileID: bootstrapCA.ProfileID,
				})
				if err != nil {
					t.Fatalf("could not sign Bootstrap Certificate: %s", err)
				}

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{(*x509.Certificate)(bootCrt.Certificate)},
					PrivateKey:            bootKey,
					InsecureSkipVerify:    true,
				}

				deviceID := fmt.Sprintf("enrolled-device-%s", uuid.NewV7().String())
				enrollKey, _ := chelpers.GenerateRSAKey(2048)
				enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, enrollKey)

				_, err = testServers.DeviceManager.Service.CreateDevice(ctx, services.CreateDeviceInput{
					ID:        deviceID,
					Alias:     deviceID,
					Tags:      []string{},
					Metadata:  map[string]any{},
					DMSID:     dms.ID,
					Icon:      "test2",
					IconColor: "#000001",
				})
				if err != nil {
					t.Fatalf("could not register device: %s", err)
				}

				enrollCRT, err := estCli.Enroll(context.Background(), enrollCSR)
				if err != nil {
					t.Fatalf("unexpected error while enrolling: %s", err)
				}

				return (*x509.Certificate)(enrollCA.Certificate.Certificate), enrollCRT, enrollKey, nil
			},
			resultCheck: func(caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				if err != nil {
					t.Fatalf("unexpected error: %s", err)
				}

				priv, ok := key.(*rsa.PrivateKey)
				if !ok {
					t.Fatalf("could not cast priv key into RSA")
				}

				valid, err := chelpers.ValidateCertAndPrivKey(cert, priv, nil)
				if err != nil {
					t.Fatalf("could not validate cert and key. Got error: %s", err)
				}

				if !valid {
					t.Fatalf("private key does not match public key")
				}

				if err = helpers.ValidateCertificate(caCert, cert, true); err != nil {
					t.Fatalf("could not validate certificate with CA: %s", err)
				}
			},
		},
		{
			name: "OK/ManualRegistration",
			run: func() (caCert, cert *x509.Certificate, key any, err error) {
				bootstrapCA, err := createCA("boot", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create bootstrap CA: %s", err)
				}

				enrollCA, err := createCA("enroll", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create Enrollment CA: %s", err)
				}

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.EnrollmentSettings.RegistrationMode = models.JITP // It is not MANDATORY to register the device before enrolling. Test that it works if manual registration is performed
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = []string{
						bootstrapCA.ID,
					}
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				bootKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				bootCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "boot-cert"}, bootKey)
				bootCrt, err := testServers.CA.Service.SignCertificate(context.Background(), services.SignCertificateInput{
					CAID:              bootstrapCA.ID,
					CertRequest:       (*models.X509CertificateRequest)(bootCsr),
					IssuanceProfileID: bootstrapCA.ProfileID,
				})
				if err != nil {
					t.Fatalf("could not sign Bootstrap Certificate: %s", err)
				}

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{(*x509.Certificate)(bootCrt.Certificate)},
					PrivateKey:            bootKey,
					InsecureSkipVerify:    true,
				}

				deviceID := fmt.Sprintf("enrolled-device-%s", uuid.NewV7().String())
				enrollKey, _ := chelpers.GenerateRSAKey(2048)
				enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, enrollKey)

				_, err = testServers.DeviceManager.Service.CreateDevice(ctx, services.CreateDeviceInput{
					ID:        deviceID,
					Alias:     deviceID,
					Tags:      []string{},
					Metadata:  map[string]any{},
					DMSID:     dms.ID,
					Icon:      "test2",
					IconColor: "#000001",
				})
				if err != nil {
					t.Fatalf("could not register device: %s", err)
				}

				enrollCRT, err := estCli.Enroll(context.Background(), enrollCSR)
				if err != nil {
					t.Fatalf("unexpected error while enrolling: %s", err)
				}

				return (*x509.Certificate)(enrollCA.Certificate.Certificate), enrollCRT, enrollKey, nil
			},
			resultCheck: func(caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				if err != nil {
					t.Fatalf("unexpected error: %s", err)
				}

				priv, ok := key.(*rsa.PrivateKey)
				if !ok {
					t.Fatalf("could not cast priv key into RSA")
				}

				valid, err := chelpers.ValidateCertAndPrivKey(cert, priv, nil)
				if err != nil {
					t.Fatalf("could not validate cert and key. Got error: %s", err)
				}

				if !valid {
					t.Fatalf("private key does not match public key")
				}

				if err = helpers.ValidateCertificate(caCert, cert, true); err != nil {
					t.Fatalf("could not validate certificate with CA: %s", err)
				}
			},
		},
		{
			name: "Err/PreRegistrationWithUnregisteredDevice",
			run: func() (caCert, cert *x509.Certificate, key any, err error) {
				bootstrapCA, err := createCA("boot", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create bootstrap CA: %s", err)
				}

				enrollCA, err := createCA("enroll", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create Enrollment CA: %s", err)
				}

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.EnrollmentSettings.RegistrationMode = models.PreRegistration
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = []string{
						bootstrapCA.ID,
					}
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				bootKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				bootCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "boot-cert"}, bootKey)
				bootCrt, err := testServers.CA.Service.SignCertificate(context.Background(), services.SignCertificateInput{
					CAID:              bootstrapCA.ID,
					CertRequest:       (*models.X509CertificateRequest)(bootCsr),
					IssuanceProfileID: bootstrapCA.ProfileID,
				})
				if err != nil {
					t.Fatalf("could not sign Bootstrap Certificate: %s", err)
				}

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{(*x509.Certificate)(bootCrt.Certificate)},
					PrivateKey:            bootKey,
					InsecureSkipVerify:    true,
				}

				deviceID := fmt.Sprintf("enrolled-device-%s", uuid.NewV7().String())
				enrollKey, _ := chelpers.GenerateRSAKey(2048)
				enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, enrollKey)

				_, err = estCli.Enroll(context.Background(), enrollCSR)
				return nil, nil, nil, err
			},
			resultCheck: func(_, _ *x509.Certificate, _ any, err error) { assertEnrollmentDenied(t, err) },
		},
		{
			name: "Err/UnauthorizedValidationCA",
			run: func() (caCert, cert *x509.Certificate, key any, err error) {
				bootstrapCA, err := createCA("boot", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create bootstrap CA: %s", err)
				}

				enrollCA, err := createCA("enroll", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create Enrollment CA: %s", err)
				}

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = []string{
						bootstrapCA.ID,
					}
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				fakeKey, _ := chelpers.GenerateRSAKey(2048)
				fakeCert, _ := chelpers.GenerateSelfSignedCertificate(fakeKey, "my-fake-cert")
				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{fakeCert},
					PrivateKey:            fakeKey,
					InsecureSkipVerify:    true,
				}

				deviceID := fmt.Sprintf("enrolled-device-%s", uuid.NewV7().String())
				enrollKey, _ := chelpers.GenerateRSAKey(2048)
				enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, enrollKey)

				_, err = estCli.Enroll(context.Background(), enrollCSR)
				return nil, nil, nil, err
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err == nil {
					t.Fatalf("expected error. Got none")
				}

				expectedErr := "invalid certificate"
				if !strings.Contains(err.Error(), expectedErr) {
					t.Fatalf("error should contain '%s'. Got error %s", expectedErr, err.Error())
				}
			},
		},
		{
			name: "Err/ExpiredCertificateNotAllowed",
			run: func() (caCert, cert *x509.Certificate, key any, err error) {
				bootstrapCA, err := createCA("boot", "1y", "1s")
				if err != nil {
					t.Fatalf("could not create bootstrap CA: %s", err)
				}

				enrollCA, err := createCA("enroll", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create Enrollment CA: %s", err)
				}

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = []string{
						bootstrapCA.ID,
					}
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				bootKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				bootCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "boot-cert"}, bootKey)
				bootCrt, err := testServers.CA.Service.SignCertificate(context.Background(), services.SignCertificateInput{
					CAID:              bootstrapCA.ID,
					CertRequest:       (*models.X509CertificateRequest)(bootCsr),
					IssuanceProfileID: bootstrapCA.ProfileID,
				})
				if err != nil {
					t.Fatalf("could not sign Bootstrap Certificate: %s", err)
				}

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{(*x509.Certificate)(bootCrt.Certificate)},
					PrivateKey:            bootKey,
					InsecureSkipVerify:    true,
				}

				deviceID := fmt.Sprintf("enrolled-device-%s", uuid.NewV7().String())
				enrollKey, _ := chelpers.GenerateRSAKey(2048)
				enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, enrollKey)

				// Wait for the certificate to expire
				time.Sleep(2 * time.Second)

				_, err = estCli.Enroll(context.Background(), enrollCSR)
				return nil, nil, nil, err
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err == nil {
					t.Fatalf("expected error. Got none")
				}

				expectedErr := "invalid certificate"
				if !strings.Contains(err.Error(), expectedErr) {
					t.Fatalf("error should contain '%s'. Got error %s", expectedErr, err.Error())
				}
			},
		},
		{
			name: "OK/ExpiredCertificateAllowed",
			run: func() (caCert, cert *x509.Certificate, key any, err error) {
				bootstrapCA, err := createCA("boot", "1y", "1s")
				if err != nil {
					t.Fatalf("could not create bootstrap CA: %s", err)
				}

				enrollCA, err := createCA("enroll", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create Enrollment CA: %s", err)
				}

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.AllowExpired = true
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = []string{
						bootstrapCA.ID,
					}
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				bootKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				bootCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "boot-cert"}, bootKey)
				bootCrt, err := testServers.CA.Service.SignCertificate(context.Background(), services.SignCertificateInput{
					CAID:              bootstrapCA.ID,
					CertRequest:       (*models.X509CertificateRequest)(bootCsr),
					IssuanceProfileID: bootstrapCA.ProfileID,
				})
				if err != nil {
					t.Fatalf("could not sign Bootstrap Certificate: %s", err)
				}

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{(*x509.Certificate)(bootCrt.Certificate)},
					PrivateKey:            bootKey,
					InsecureSkipVerify:    true,
				}

				deviceID := fmt.Sprintf("enrolled-device-%s", uuid.NewV7().String())
				enrollKey, _ := chelpers.GenerateRSAKey(2048)
				enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, enrollKey)

				// Wait for the certificate to expire
				time.Sleep(2 * time.Second)

				enrollCRT, err := estCli.Enroll(context.Background(), enrollCSR)
				if err != nil {
					t.Fatalf("unexpected error while enrolling: %s", err)
				}

				return (*x509.Certificate)(enrollCA.Certificate.Certificate), enrollCRT, enrollKey, nil

			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err != nil {
					t.Fatalf("unexpected error: %s", err)
				}

				priv, ok := key.(*rsa.PrivateKey)
				if !ok {
					t.Fatalf("could not cast priv key into RSA")
				}

				valid, err := chelpers.ValidateCertAndPrivKey(cert, priv, nil)
				if err != nil {
					t.Fatalf("could not validate cert and key. Got error: %s", err)
				}

				if !valid {
					t.Fatalf("private key does not match public key")
				}

				if err = helpers.ValidateCertificate(caCert, cert, true); err != nil {
					t.Fatalf("could not validate certificate with CA: %s", err)
				}
			},
		},
		{
			name: "Err/RevokedCertificate",
			run: func() (caCert, cert *x509.Certificate, key any, err error) {
				bootstrapCA, err := createCA("boot", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create bootstrap CA: %s", err)
				}

				enrollCA, err := createCA("enroll", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create Enrollment CA: %s", err)
				}

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = []string{
						bootstrapCA.ID,
					}
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				bootKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				bootCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "boot-cert"}, bootKey)
				bootCrt, err := testServers.CA.Service.SignCertificate(context.Background(), services.SignCertificateInput{
					CAID:              bootstrapCA.ID,
					CertRequest:       (*models.X509CertificateRequest)(bootCsr),
					IssuanceProfileID: bootstrapCA.ProfileID,
				})
				if err != nil {
					t.Fatalf("could not sign Bootstrap Certificate: %s", err)
				}

				_, err = testServers.CA.Service.UpdateCertificateStatus(context.Background(), services.UpdateCertificateStatusInput{
					SerialNumber:     bootCrt.SerialNumber,
					NewStatus:        models.StatusRevoked,
					RevocationReason: ocsp.KeyCompromise,
				})
				if err != nil {
					t.Fatalf("could not revoke Bootstrap Certificate: %s", err)
				}

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{(*x509.Certificate)(bootCrt.Certificate)},
					PrivateKey:            bootKey,
					InsecureSkipVerify:    true,
				}

				deviceID := fmt.Sprintf("enrolled-device-%s", uuid.NewV7().String())
				enrollKey, _ := chelpers.GenerateRSAKey(2048)
				enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, enrollKey)

				_, err = estCli.Enroll(context.Background(), enrollCSR)
				return nil, nil, nil, err
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err == nil {
					t.Fatalf("expected error. Got none")
				}

				expectedErr := "certificate is revoked"
				if !strings.Contains(err.Error(), expectedErr) {
					t.Fatalf("error should contain '%s'. Got error %s", expectedErr, err.Error())
				}
			},
		},
		{
			name: "Err/RevokedCertificateExpiredAllowed",
			run: func() (caCert, cert *x509.Certificate, key any, err error) {
				bootstrapCA, err := createCA("boot", "1y", "1s")
				if err != nil {
					t.Fatalf("could not create bootstrap CA: %s", err)
				}

				enrollCA, err := createCA("enroll", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create Enrollment CA: %s", err)
				}

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.AllowExpired = true
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = []string{
						bootstrapCA.ID,
					}
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				bootKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				bootCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "boot-cert"}, bootKey)
				bootCrt, err := testServers.CA.Service.SignCertificate(context.Background(), services.SignCertificateInput{
					CAID:              bootstrapCA.ID,
					CertRequest:       (*models.X509CertificateRequest)(bootCsr),
					IssuanceProfileID: bootstrapCA.ProfileID,
				})
				if err != nil {
					t.Fatalf("could not sign Bootstrap Certificate: %s", err)
				}

				_, err = testServers.CA.Service.UpdateCertificateStatus(context.Background(), services.UpdateCertificateStatusInput{
					SerialNumber:     bootCrt.SerialNumber,
					NewStatus:        models.StatusRevoked,
					RevocationReason: ocsp.KeyCompromise,
				})
				if err != nil {
					t.Fatalf("could not revoke Bootstrap Certificate: %s", err)
				}

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{(*x509.Certificate)(bootCrt.Certificate)},
					PrivateKey:            bootKey,
					InsecureSkipVerify:    true,
				}

				deviceID := fmt.Sprintf("enrolled-device-%s", uuid.NewV7().String())
				enrollKey, _ := chelpers.GenerateRSAKey(2048)
				enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, enrollKey)

				// Wait for the certificate to expire
				time.Sleep(2 * time.Second)

				_, err = estCli.Enroll(context.Background(), enrollCSR)
				return nil, nil, nil, err
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err == nil {
					t.Fatalf("expected error. Got none")
				}

				expectedErr := "certificate is revoked"
				if !strings.Contains(err.Error(), expectedErr) {
					t.Fatalf("error should contain '%s'. Got error %s", expectedErr, err.Error())
				}
			},
		},
		{
			name: "Err/AlreadyEnrolled",
			run: func() (caCert, cert *x509.Certificate, key any, err error) {
				bootstrapCA, err := createCA("boot", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create bootstrap CA: %s", err)
				}

				enrollCA, err := createCA("enroll", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create Enrollment CA: %s", err)
				}

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnableReplaceableEnrollment = false
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = []string{
						bootstrapCA.ID,
					}
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				bootKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				bootCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "boot-cert"}, bootKey)
				bootCrt, err := testServers.CA.Service.SignCertificate(context.Background(), services.SignCertificateInput{
					CAID:              bootstrapCA.ID,
					CertRequest:       (*models.X509CertificateRequest)(bootCsr),
					IssuanceProfileID: bootstrapCA.ProfileID,
				})
				if err != nil {
					t.Fatalf("could not sign Bootstrap Certificate: %s", err)
				}

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{(*x509.Certificate)(bootCrt.Certificate)},
					PrivateKey:            bootKey,
					InsecureSkipVerify:    true,
				}

				deviceID := fmt.Sprintf("enrolled-device-%s", uuid.NewV7().String())
				enrollKey, _ := chelpers.GenerateRSAKey(2048)
				enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, enrollKey)

				_, err = estCli.Enroll(context.Background(), enrollCSR)
				if err != nil {
					t.Fatalf("could not enroll device for the first time: %s", err)
				}

				_, err = estCli.Enroll(context.Background(), enrollCSR)
				return nil, nil, nil, err
			},
			resultCheck: func(_, _ *x509.Certificate, _ any, err error) { assertEnrollmentDenied(t, err) },
		},
		{
			// A decommissioned device is retired for good: even a DMS that allows replacing enrollments must not
			// issue it a new certificate.
			name: "Err/DecommissionedDevice",
			run: func() (caCert, cert *x509.Certificate, key any, err error) {
				bootstrapCA, err := createCA("boot", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create bootstrap CA: %s", err)
				}

				enrollCA, err := createCA("enroll", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create Enrollment CA: %s", err)
				}

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnableReplaceableEnrollment = true
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = []string{
						bootstrapCA.ID,
					}
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				bootKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				bootCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "boot-cert"}, bootKey)
				bootCrt, err := testServers.CA.Service.SignCertificate(context.Background(), services.SignCertificateInput{
					CAID:              bootstrapCA.ID,
					CertRequest:       (*models.X509CertificateRequest)(bootCsr),
					IssuanceProfileID: bootstrapCA.ProfileID,
				})
				if err != nil {
					t.Fatalf("could not sign Bootstrap Certificate: %s", err)
				}

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{(*x509.Certificate)(bootCrt.Certificate)},
					PrivateKey:            bootKey,
					InsecureSkipVerify:    true,
				}

				deviceID := fmt.Sprintf("decommissioned-device-%s", uuid.NewV7().String())
				enrollKey, _ := chelpers.GenerateRSAKey(2048)
				enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, enrollKey)

				_, err = estCli.Enroll(context.Background(), enrollCSR)
				if err != nil {
					t.Fatalf("could not enroll device for the first time: %s", err)
				}

				_, err = testServers.DeviceManager.Service.UpdateDeviceStatus(context.Background(), services.UpdateDeviceStatusInput{
					ID:        deviceID,
					NewStatus: models.DeviceDecommissioned,
				})
				if err != nil {
					t.Fatalf("could not decommission device: %s", err)
				}

				issued := countIssuedCertificates(t, testServers, enrollCA.ID)
				_, err = estCli.Enroll(context.Background(), enrollCSR)
				if after := countIssuedCertificates(t, testServers, enrollCA.ID); after != issued {
					t.Fatalf("no certificate must be issued to a decommissioned device: enrollment CA went from %d to %d certificates", issued, after)
				}

				return nil, nil, nil, err
			},
			resultCheck: func(_, _ *x509.Certificate, _ any, err error) { assertEnrollmentDenied(t, err) },
		},
		{
			name: "Err/BelongsToOtherDMS",
			run: func() (caCert, cert *x509.Certificate, key any, err error) {
				bootstrapCA, err := createCA("boot", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create bootstrap CA: %s", err)
				}

				enrollCA, err := createCA("enroll", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create Enrollment CA: %s", err)
				}

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnableReplaceableEnrollment = true
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = []string{
						bootstrapCA.ID,
					}
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				dms2, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnableReplaceableEnrollment = true
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = []string{
						bootstrapCA.ID,
					}
				})
				if err != nil {
					t.Fatalf("could not create DMS 2: %s", err)
				}

				bootKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				bootCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "boot-cert"}, bootKey)
				bootCrt, err := testServers.CA.Service.SignCertificate(ctx, services.SignCertificateInput{
					CAID:              bootstrapCA.ID,
					CertRequest:       (*models.X509CertificateRequest)(bootCsr),
					IssuanceProfileID: bootstrapCA.ProfileID,
				})
				if err != nil {
					t.Fatalf("could not sign Bootstrap Certificate: %s", err)
				}

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms2.ID, // This is the key part. We will be enrolling in DMS2
					Certificates:          []*x509.Certificate{(*x509.Certificate)(bootCrt.Certificate)},
					PrivateKey:            bootKey,
					InsecureSkipVerify:    true,
				}

				deviceID := fmt.Sprintf("enrolled-device-%s", uuid.NewV7().String())

				_, err = testServers.DeviceManager.Service.CreateDevice(ctx, services.CreateDeviceInput{
					ID:        deviceID,
					Alias:     deviceID,
					Tags:      []string{},
					Metadata:  map[string]any{},
					DMSID:     dms.ID, // But the device belongs to DMS1
					Icon:      "test2",
					IconColor: "#000001",
				})
				if err != nil {
					t.Fatalf("could not register device: %s", err)
				}

				enrollKey, _ := chelpers.GenerateRSAKey(2048)
				enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, enrollKey)

				_, err = estCli.Enroll(context.Background(), enrollCSR)
				return nil, nil, nil, err
			},
			resultCheck: func(_, _ *x509.Certificate, _ any, err error) { assertEnrollmentDenied(t, err) },
		},
		{
			name: "OK/ExternalWebHook",
			run: func() (caCert, cert *x509.Certificate, key any, err error) {
				enrollCA, err := createCA("enroll", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create Enrollment CA: %s", err)
				}

				router, url, cleanup, err := tests.StartWebhookServer()
				if err != nil {
					t.Fatalf("could not start webhook server: %s", err)
				}

				defer cleanup()

				router.POST("/verify", func(c *gin.Context) {
					var b map[string]any
					err := c.BindJSON(&b)
					if err != nil {
						c.JSON(400, gin.H{})
						return
					}

					if b["csr"] == nil || b["csr"].(string) == "" {
						c.JSON(400, gin.H{})
						return
					}
					if b["aps"] == nil || b["aps"].(string) == "" {
						c.JSON(400, gin.H{})
						return
					}
					if b["device_cn"] == nil || b["device_cn"].(string) == "" {
						c.JSON(400, gin.H{})
						return
					}
					if b["http_request"] == nil {
						c.JSON(400, gin.H{})
						return
					}

					request := b["http_request"].(map[string]any)
					if request["headers"] == nil || request["headers"].(map[string]any) == nil {
						c.JSON(400, gin.H{})
						return
					}
					if request["url"] == nil || request["url"].(string) == "" {
						c.JSON(400, gin.H{})
						return
					}

					c.JSON(200, gin.H{"authorized": true})
				})

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthMode = "EXTERNAL_WEBHOOK"
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsExternalWebhook = models.WebhookCall{
						Name:   "myHook",
						Url:    url + "/verify",
						Config: insecureWebhookTestClient(),
					}
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{},
					PrivateKey:            nil,
					InsecureSkipVerify:    true,
				}

				deviceID := fmt.Sprintf("enrolled-device-%s", uuid.NewV7().String())
				enrollKey, _ := chelpers.GenerateRSAKey(2048)
				enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, enrollKey)

				enrollCRT, err := estCli.Enroll(context.Background(), enrollCSR)
				if err != nil {
					t.Fatalf("unexpected error while enrolling: %s", err)
				}

				return (*x509.Certificate)(enrollCA.Certificate.Certificate), enrollCRT, enrollKey, nil
			},
			resultCheck: func(caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				if err != nil {
					t.Fatalf("unexpected error: %s", err)
				}
			},
		},
		{
			name: "Err/ExternalWebHookUnauthorized",
			run: func() (caCert, cert *x509.Certificate, key any, err error) {
				enrollCA, err := createCA("enroll", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create Enrollment CA: %s", err)
				}

				router, url, cleanup, err := tests.StartWebhookServer()
				if err != nil {
					t.Fatalf("could not start webhook server: %s", err)
				}

				defer cleanup()

				router.POST("/verify", func(c *gin.Context) {
					c.JSON(200, gin.H{"authorized": false})
				})

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthMode = "EXTERNAL_WEBHOOK"
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsExternalWebhook = models.WebhookCall{
						Name:   "myHook",
						Url:    url + "/verify",
						Config: insecureWebhookTestClient(),
					}
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{},
					PrivateKey:            nil,
					InsecureSkipVerify:    true,
				}

				deviceID := fmt.Sprintf("enrolled-device-%s", uuid.NewV7().String())
				enrollKey, _ := chelpers.GenerateRSAKey(2048)
				enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, enrollKey)

				_, err = estCli.Enroll(context.Background(), enrollCSR)
				return nil, nil, nil, err
			},
			resultCheck: func(caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				if err == nil {
					t.Fatalf("expected error. Got none")
				}

				if !strings.Contains(err.Error(), "external webhook denied enrollment") {
					t.Fatalf("error should contain 'external webhook denied enrollment'. Got error %s", err.Error())
				}
			},
		},
		{
			name: "OK/ExternalWebHook-WithApiKey",
			run: func() (caCert, cert *x509.Certificate, key any, err error) {
				enrollCA, err := createCA("enroll", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create Enrollment CA: %s", err)
				}

				router, url, cleanup, err := tests.StartWebhookServer()
				if err != nil {
					t.Fatalf("could not start webhook server: %s", err)
				}

				defer cleanup()

				var unauthorized atomic.Int32
				router.POST("/verify", func(c *gin.Context) {
					apiKey := c.GetHeader("X-API-Key")
					if apiKey != "mySecret" {
						unauthorized.Add(1)
						c.JSON(401, gin.H{})
						return
					}

					c.JSON(200, gin.H{"authorized": true})
				})

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthMode = "EXTERNAL_WEBHOOK"
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsExternalWebhook = models.WebhookCall{
						Name:   "myHook",
						Url:    url + "/verify",
						Config: insecureWebhookTestClient(),
					}
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{},
					PrivateKey:            nil,
					InsecureSkipVerify:    true,
				}

				deviceID := fmt.Sprintf("enrolled-device-%s", uuid.NewV7().String())
				enrollKey, _ := chelpers.GenerateRSAKey(2048)
				enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, enrollKey)

				_, err = estCli.Enroll(context.Background(), enrollCSR)
				if err == nil {
					t.Fatalf("expected error. Got none")
				}
				// The device only gets a generic error: the webhook failure stays in the service log.
				if !strings.Contains(err.Error(), "error while calling external webhook") {
					t.Fatalf("error should contain 'error while calling external webhook'. Got error %s", err.Error())
				}
				if got := unauthorized.Load(); got != 1 {
					t.Fatalf("webhook should have rejected one call without the API key. Got %d", got)
				}

				dms.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsExternalWebhook.Config.AuthMode = config.ApiKey
				dms.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsExternalWebhook.Config.AuthApiKeyOptions = config.AuthApiKeyOptions{
					Header: "X-API-Key",
					Key:    "mySecret",
				}

				_, err = dmsMgr.Service.UpdateDMS(context.Background(), services.UpdateDMSInput{
					ID:       dms.ID,
					Name:     dms.Name,
					Metadata: dms.Metadata,
					Settings: &dms.Settings,
				})
				if err != nil {
					t.Fatalf("could not update DMS: %s", err)
				}

				enrollCRT, err := estCli.Enroll(context.Background(), enrollCSR)
				return (*x509.Certificate)(enrollCA.Certificate.Certificate), enrollCRT, enrollKey, err
			},
			resultCheck: func(caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				if err != nil {
					t.Fatalf("unexpected error: %s", err)
				}
			},
		},
		{
			// The webhook handler blocks indefinitely; the DMS service enforces a
			// configurable context deadline on webhook calls (set to 2s here to stay
			// well below the server's 10s WriteTimeout), so enrollment must be
			// rejected with a timeout error.
			name: "Err/ExternalWebHookTimeout",
			run: func() (caCert, cert *x509.Certificate, key any, err error) {
				enrollCA, err := createCA("enroll", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create Enrollment CA: %s", err)
				}

				router, url, cleanup, err := tests.StartWebhookServer()
				if err != nil {
					t.Fatalf("could not start webhook server: %s", err)
				}

				defer cleanup()

				router.POST("/verify", func(c *gin.Context) {
					// Block until the request context is cancelled (server shutdown)
					// or the fallback timer fires, simulating a hung webhook that
					// never responds before the configured CallTimeout fires.
					select {
					case <-c.Request.Context().Done():
					case <-time.After(30 * time.Second):
					}
				})

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthMode = "EXTERNAL_WEBHOOK"
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsExternalWebhook = models.WebhookCall{
						Name: "myHook",
						Url:  url + "/verify",
						Config: func() models.WebhookCallHttpClient {
							c := insecureWebhookTestClient()
							// Use a short timeout so it fires well before the server's
							// 10-second WriteTimeout, avoiding a TLS connection race.
							c.CallTimeout = models.TimeDuration(2 * time.Second)
							return c
						}(),
					}
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{},
					PrivateKey:            nil,
					InsecureSkipVerify:    true,
				}

				deviceID := fmt.Sprintf("enrolled-device-%s", uuid.NewV7().String())
				enrollKey, _ := chelpers.GenerateRSAKey(2048)
				enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, enrollKey)

				_, err = estCli.Enroll(context.Background(), enrollCSR)
				return nil, nil, nil, err
			},
			resultCheck: func(caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				if err == nil {
					t.Fatalf("expected error. Got none")
				}

				if !strings.Contains(err.Error(), "external webhook authorization timed out or was canceled") {
					t.Fatalf("error should contain 'external webhook authorization timed out or was canceled'. Got error %s", err.Error())
				}
			},
		},
		// TODO: Find a way of testing this. As of now, this causes a problem since the Testing Instance is launched under
		// dev.lamassu.test domain. Then the DMS requests an OCSP/CRL request to https://dev.lamassu.test/api/va/crl/xxxx which
		// is unreachable. We need a way of proxying dev.lamassu.test => localhost:xxxx (each test has a random port).
		// {
		// 	name: "Err/ExternalRevokedCertificate",
		// 	run: func() (caCert, cert *x509.Certificate, key any, err error) {
		// 		_, externalTestServers, err := StartDMSManagerServiceTestServer(t)
		// 		if err != nil {
		// 			t.Fatalf("could not create Second DMS Manager test server: %s", err)
		// 		}

		// 		lifespanCABootDur, _ := models.ParseDuration("1y")
		// 		issuanceCABootDur, _ := models.ParseDuration("1m")
		// 		bootstrapCA, err := externalTestServers.CA.Service.CreateCA(context.Background(), services.CreateCAInput{
		// 			KeyMetadata:        models.KeyMetadata{Type: models.KeyType(x509.ECDSA), Bits: 224},
		// 			Subject:            models.Subject{CommonName: "ExternalCA"},
		// 			CAExpiration:       models.Validity{Type: models.Duration, Duration: (*models.TimeDuration)(&lifespanCABootDur)},
		// 			IssuanceExpiration: models.Validity{Type: models.Duration, Duration: (*models.TimeDuration)(&issuanceCABootDur)},
		// 			Metadata:           map[string]any{},
		// 		})
		// 		if err != nil {
		// 			t.Fatalf("could not create external Bootstrap CA: %s", err)
		// 		}

		// 		importedBootstrapCA, err := testServers.CA.Service.ImportCA(context.Background(), services.ImportCAInput{
		// 			ID:                 fmt.Sprintf("my-external-CA-%s", uuid.NewV7().String()),
		// 			CAType:             models.CertificateTypeImportedWithoutKey,
		// 			IssuanceExpiration: models.Validity{Type: models.Duration, Duration: (*models.TimeDuration)(&issuanceCABootDur)},
		// 			CACertificate:      bootstrapCA.Certificate.Certificate,
		// 		})
		// 		if err != nil {
		// 			t.Fatalf("could not import external Bootstrap CA: %s", err)
		// 		}

		// 		enrollCA, err := createCA("enroll", "1y", "1m")
		// 		if err != nil {
		// 			t.Fatalf("could not create Enrollment CA: %s", err)
		// 		}

		// 		dms, err := createDMS(func(in *services.CreateDMSInput) {
		// 			in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
		// 			in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = []string{
		// 				importedBootstrapCA.ID,
		// 			}
		// 		})
		// 		if err != nil {
		// 			t.Fatalf("could not create DMS: %s", err)
		// 		}

		// 		bootKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
		// 		bootCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "boot-cert"}, bootKey)
		// 		bootCrt, err := externalTestServers.CA.Service.SignCertificate(context.Background(), services.SignCertificateInput{
		// 			CAID:         bootstrapCA.ID,
		// 			CertRequest:  (*models.X509CertificateRequest)(bootCsr),
		// 			IssuanceProfile: models.IssuanceProfile{
		// 				Validity:        bootstrapCA.Validity,
		// 					SignAsCA:        false,
		// 					HonorSubject:    true,
		// 					HonorExtensions: true,
		// 			},
		// 		})
		// 		if err != nil {
		// 			t.Fatalf("could not sign Bootstrap Certificate: %s", err)
		// 		}

		// 		_, err = externalTestServers.CA.Service.UpdateCertificateStatus(context.Background(), services.UpdateCertificateStatusInput{
		// 			SerialNumber:     bootCrt.SerialNumber,
		// 			NewStatus:        models.StatusRevoked,
		// 			RevocationReason: ocsp.KeyCompromise,
		// 		})
		// 		if err != nil {
		// 			t.Fatalf("could not revoke Bootstrap Certificate: %s", err)
		// 		}

		// 		estCli := est.Client{
		// 			Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
		// 			AdditionalPathSegment: dms.ID,
		// 			Certificates:          []*x509.Certificate{(*x509.Certificate)(bootCrt.Certificate)},
		// 			PrivateKey:            bootKey,
		// 			InsecureSkipVerify:    true,
		// 		}

		// 		deviceID := fmt.Sprintf("enrolled-device-%s", uuid.NewV7().String())
		// 		enrollKey, _ := chelpers.GenerateRSAKey(2048)
		// 		enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, enrollKey)

		// 		_, err = estCli.Enroll(context.Background(), enrollCSR)
		// 		return nil, nil, nil, err
		// 	},
		// 	resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
		// 		if err == nil {
		// 			t.Fatalf("expected error. Got none")
		// 		}

		// 		expectedErr := "certificate is revoked"
		// 		if !strings.Contains(err.Error(), expectedErr) {
		// 			t.Fatalf("error should contain '%s'. Got error %s", expectedErr, err.Error())
		// 		}
		// 	},
		// },
		{
			name: "OK/PEMOutput",
			run: func() (caCert, cert *x509.Certificate, key any, err error) {
				bootstrapCA, err := createCA("boot", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create bootstrap CA: %s", err)
				}

				enrollCA, err := createCA("enroll", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create Enrollment CA: %s", err)
				}

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = []string{
						bootstrapCA.ID,
					}
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				bootKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				bootCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "boot-cert"}, bootKey)
				bootCrt, err := testServers.CA.Service.SignCertificate(ctx, services.SignCertificateInput{
					CAID:              bootstrapCA.ID,
					CertRequest:       (*models.X509CertificateRequest)(bootCsr),
					IssuanceProfileID: bootstrapCA.ProfileID,
				})
				if err != nil {
					t.Fatalf("could not sign Bootstrap Certificate: %s", err)
				}

				estCli := pemESTClient{
					baseEndpoint: fmt.Sprintf("https://localhost:%d/.well-known/est/%s", dmsMgr.Port, dms.ID),
					cert:         (*x509.Certificate)(bootCrt.Certificate),
					key:          bootKey,
				}

				deviceID := fmt.Sprintf("enrolled-device-%s", uuid.NewV7().String())
				enrollKey, _ := chelpers.GenerateRSAKey(2048)
				enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, enrollKey)

				enrollCRT, err := estCli.Enroll(enrollCSR)
				if err != nil {
					t.Fatalf("unexpected error while enrolling: %s", err)
				}

				return (*x509.Certificate)(enrollCA.Certificate.Certificate), enrollCRT, enrollKey, nil
			},
			resultCheck: func(caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				if err != nil {
					t.Fatalf("unexpected error: %s", err)
				}

				priv, ok := key.(*rsa.PrivateKey)
				if !ok {
					t.Fatal("could not cast priv key into RSA")
				}

				valid, err := chelpers.ValidateCertAndPrivKey(cert, priv, nil)
				if err != nil {
					t.Fatalf("could not validate cert and key. Got error: %s", err)
				}

				if !valid {
					t.Fatalf("private key does not match public key")
				}

				if err = helpers.ValidateCertificate(caCert, cert, true); err != nil {
					t.Fatalf("could not validate certificate with CA: %s", err)
				}
			},
		},
		{
			name: "OK/SkipInvalidCSRSignature",
			run: func() (caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				bootstrapCA, err := createCA("boot", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create bootstrap CA: %s", err)
				}

				enrollCA, err := createCA("enroll", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create Enrollment CA: %s", err)
				}

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = []string{
						bootstrapCA.ID,
					}
					in.Settings.EnrollmentSettings.VerifyCSRSignature = false
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				bootKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				bootCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "boot-cert"}, bootKey)
				bootCrt, err := testServers.CA.Service.SignCertificate(context.Background(), services.SignCertificateInput{
					CAID:              bootstrapCA.ID,
					CertRequest:       (*models.X509CertificateRequest)(bootCsr),
					IssuanceProfileID: bootstrapCA.ProfileID,
				})
				if err != nil {
					t.Fatalf("could not sign Bootstrap Certificate: %s", err)
				}

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{(*x509.Certificate)(bootCrt.Certificate)},
					PrivateKey:            bootKey,
					InsecureSkipVerify:    true,
				}

				deviceID := fmt.Sprintf("enrolled-device-%s", uuid.NewV7().String())
				enrollKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, enrollKey)

				badCSR, err := corruptCSR(enrollCSR)
				if err != nil {
					t.Fatalf("failed to parse corrupted CSR: %v", err)
				}

				enrollCRT, err := estCli.Enroll(context.Background(), badCSR)
				if err != nil {
					t.Fatalf("unexpected error while enrolling: %s", err)
				}

				return (*x509.Certificate)(enrollCA.Certificate.Certificate), enrollCRT, enrollKey, nil
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err != nil {
					t.Fatalf("unexpected error: %s", err)
				}

				priv, ok := key.(*ecdsa.PrivateKey)
				if !ok {
					t.Fatalf("could not cast priv key into ECDSA")
				}

				valid, err := chelpers.ValidateCertAndPrivKey(cert, nil, priv)
				if err != nil {
					t.Fatalf("could not validate cert and key. Got error: %s", err)
				}

				if !valid {
					t.Fatalf("private key does not match public key")
				}

				if err = helpers.ValidateCertificate(caCert, cert, true); err != nil {
					t.Fatalf("could not validate certificate with CA: %s", err)
				}
			},
		},
		{
			name: "Err/InvalidCSRSignature",
			run: func() (caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				bootstrapCA, err := createCA("boot", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create bootstrap CA: %s", err)
				}

				enrollCA, err := createCA("enroll", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create Enrollment CA: %s", err)
				}

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = []string{
						bootstrapCA.ID,
					}
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				bootKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				bootCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "boot-cert"}, bootKey)
				bootCrt, err := testServers.CA.Service.SignCertificate(context.Background(), services.SignCertificateInput{
					CAID:              bootstrapCA.ID,
					CertRequest:       (*models.X509CertificateRequest)(bootCsr),
					IssuanceProfileID: bootstrapCA.ProfileID,
				})
				if err != nil {
					t.Fatalf("could not sign Bootstrap Certificate: %s", err)
				}

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{(*x509.Certificate)(bootCrt.Certificate)},
					PrivateKey:            bootKey,
					InsecureSkipVerify:    true,
				}

				deviceID := fmt.Sprintf("enrolled-device-%s", uuid.NewV7().String())
				enrollKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, enrollKey)

				badCSR, err := corruptCSR(enrollCSR)
				if err != nil {
					t.Fatalf("failed to parse corrupted CSR: %v", err)
				}

				_, err = estCli.Enroll(context.Background(), badCSR)
				return nil, nil, nil, err
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err == nil {
					t.Fatalf("expected error. Got none")
				}

				expectedErr := "invalid CSR signature"
				if !strings.Contains(err.Error(), expectedErr) {
					t.Fatalf("error should contain '%s'. Got error %s", expectedErr, err.Error())
				}
			},
		},
		{
			name: "OK/IssuanceProfile",
			run: func() (caCert, cert *x509.Certificate, key any, err error) {
				bootstrapCA, err := createCA("boot", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create bootstrap CA: %s", err)
				}

				enrollCA, err := createCA("enroll", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create Enrollment CA: %s", err)
				}

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = []string{
						bootstrapCA.ID,
					}
					in.Settings.IssuanceProfile = &models.IssuanceProfile{
						Validity: models.Validity{
							Type:     models.Duration,
							Duration: models.TimeDuration(time.Hour * 24 * 30), // 30 days
						},
						SignAsCA: false,
						ExtendedKeyUsages: []models.X509ExtKeyUsage{
							models.X509ExtKeyUsage(x509.ExtKeyUsageClientAuth),
							models.X509ExtKeyUsage(x509.ExtKeyUsageServerAuth),
						},
						HonorSubject:    true,
						HonorExtensions: true,
					}
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				bootKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				bootCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "boot-cert"}, bootKey)
				bootCrt, err := testServers.CA.Service.SignCertificate(ctx, services.SignCertificateInput{
					CAID:              bootstrapCA.ID,
					CertRequest:       (*models.X509CertificateRequest)(bootCsr),
					IssuanceProfileID: bootstrapCA.ProfileID,
				})
				if err != nil {
					t.Fatalf("could not sign Bootstrap Certificate: %s", err)
				}

				estCli := pemESTClient{
					baseEndpoint: fmt.Sprintf("https://localhost:%d/.well-known/est/%s", dmsMgr.Port, dms.ID),
					cert:         (*x509.Certificate)(bootCrt.Certificate),
					key:          bootKey,
				}

				deviceID := fmt.Sprintf("enrolled-device-%s", uuid.NewV7().String())
				enrollKey, _ := chelpers.GenerateRSAKey(2048)
				enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, enrollKey)

				enrollCRT, err := estCli.Enroll(enrollCSR)
				if err != nil {
					t.Fatalf("unexpected error while enrolling: %s", err)
				}

				return (*x509.Certificate)(enrollCA.Certificate.Certificate), enrollCRT, enrollKey, nil
			},
			resultCheck: func(caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				if err != nil {
					t.Fatalf("unexpected error: %s", err)
				}

				priv, ok := key.(*rsa.PrivateKey)
				if !ok {
					t.Fatal("could not cast priv key into RSA")
				}

				valid, err := chelpers.ValidateCertAndPrivKey(cert, priv, nil)
				if err != nil {
					t.Fatalf("could not validate cert and key. Got error: %s", err)
				}

				if !valid {
					t.Fatalf("private key does not match public key")
				}

				if err = helpers.ValidateCertificate(caCert, cert, true); err != nil {
					t.Fatalf("could not validate certificate with CA: %s", err)
				}
			},
		},
		{
			// ChainLevelValidation=0 means disabled: no trimming regardless of chain length.
			// Client sends a 2-cert chain; condition (ChainLevelValidation > 0) is false,
			// so clientCerts is never trimmed and enrollment succeeds.
			name: "OK/ChainLevelValidation=0/DisabledNoTrimming",
			run: func() (caCert, cert *x509.Certificate, key any, err error) {
				bootstrapCA, err := createCA("boot", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create bootstrap CA: %s", err)
				}

				enrollCA, err := createCA("enroll", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create Enrollment CA: %s", err)
				}

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ChainLevelValidation = 0
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = []string{
						bootstrapCA.ID,
					}
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				bootKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				bootCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "boot-cert"}, bootKey)
				bootCrt, err := testServers.CA.Service.SignCertificate(ctx, services.SignCertificateInput{
					CAID:              bootstrapCA.ID,
					CertRequest:       (*models.X509CertificateRequest)(bootCsr),
					IssuanceProfileID: bootstrapCA.ProfileID,
				})
				if err != nil {
					t.Fatalf("could not sign Bootstrap Certificate: %s", err)
				}

				// Send a 2-cert chain: leaf + bootstrap CA cert. With ChainLevelValidation=0
				// the condition is never triggered, so the full chain is kept and enrollment
				// is expected to succeed.
				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates: []*x509.Certificate{
						(*x509.Certificate)(bootCrt.Certificate),
						(*x509.Certificate)(bootstrapCA.Certificate.Certificate),
					},
					PrivateKey:         bootKey,
					InsecureSkipVerify: true,
				}

				deviceID := fmt.Sprintf("enrolled-device-%s", uuid.NewV7().String())
				enrollKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, enrollKey)

				enrollCRT, err := estCli.Enroll(ctx, enrollCSR)
				if err != nil {
					t.Fatalf("unexpected error while enrolling: %s", err)
				}

				return (*x509.Certificate)(enrollCA.Certificate.Certificate), enrollCRT, enrollKey, nil
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err != nil {
					t.Fatalf("unexpected error: %s", err)
				}

				priv, ok := key.(*ecdsa.PrivateKey)
				if !ok {
					t.Fatalf("could not cast priv key into ECDSA")
				}

				valid, err := chelpers.ValidateCertAndPrivKey(cert, nil, priv)
				if err != nil {
					t.Fatalf("could not validate cert and key. Got error: %s", err)
				}

				if !valid {
					t.Fatalf("private key does not match public key")
				}

				if err = helpers.ValidateCertificate(caCert, cert, true); err != nil {
					t.Fatalf("could not validate certificate with CA: %s", err)
				}
			},
		},
		{
			// ChainLevelValidation=1 with a single-cert chain (exactly at the limit).
			// Condition (len(clientCerts) > ChainLevelValidation) is false (1 > 1 is false),
			// so no trimming occurs and enrollment succeeds.
			name: "OK/ChainLevelValidation=1/SingleCertAtLimit",
			run: func() (caCert, cert *x509.Certificate, key any, err error) {
				bootstrapCA, err := createCA("boot", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create bootstrap CA: %s", err)
				}

				enrollCA, err := createCA("enroll", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create Enrollment CA: %s", err)
				}

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ChainLevelValidation = 1
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = []string{
						bootstrapCA.ID,
					}
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				bootKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				bootCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "boot-cert"}, bootKey)
				bootCrt, err := testServers.CA.Service.SignCertificate(ctx, services.SignCertificateInput{
					CAID:              bootstrapCA.ID,
					CertRequest:       (*models.X509CertificateRequest)(bootCsr),
					IssuanceProfileID: bootstrapCA.ProfileID,
				})
				if err != nil {
					t.Fatalf("could not sign Bootstrap Certificate: %s", err)
				}

				// Single cert chain: len == ChainLevelValidation, so no trimming.
				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{(*x509.Certificate)(bootCrt.Certificate)},
					PrivateKey:            bootKey,
					InsecureSkipVerify:    true,
				}

				deviceID := fmt.Sprintf("enrolled-device-%s", uuid.NewV7().String())
				enrollKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, enrollKey)

				enrollCRT, err := estCli.Enroll(ctx, enrollCSR)
				if err != nil {
					t.Fatalf("unexpected error while enrolling: %s", err)
				}

				return (*x509.Certificate)(enrollCA.Certificate.Certificate), enrollCRT, enrollKey, nil
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err != nil {
					t.Fatalf("unexpected error: %s", err)
				}

				priv, ok := key.(*ecdsa.PrivateKey)
				if !ok {
					t.Fatalf("could not cast priv key into ECDSA")
				}

				valid, err := chelpers.ValidateCertAndPrivKey(cert, nil, priv)
				if err != nil {
					t.Fatalf("could not validate cert and key. Got error: %s", err)
				}

				if !valid {
					t.Fatalf("private key does not match public key")
				}

				if err = helpers.ValidateCertificate(caCert, cert, true); err != nil {
					t.Fatalf("could not validate certificate with CA: %s", err)
				}
			},
		},
		{
			// ChainLevelValidation=1 with a 2-cert chain (exceeds the limit).
			// Condition (len(clientCerts)=2 > ChainLevelValidation=1) is true, so the chain
			// is trimmed to [leafCert]. The leaf cert is still valid against the bootstrap CA,
			// so enrollment succeeds.
			name: "OK/ChainLevelValidation=1/TrimmedChainFrom2",
			run: func() (caCert, cert *x509.Certificate, key any, err error) {
				bootstrapCA, err := createCA("boot", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create bootstrap CA: %s", err)
				}

				enrollCA, err := createCA("enroll", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create Enrollment CA: %s", err)
				}

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ChainLevelValidation = 1
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = []string{
						bootstrapCA.ID,
					}
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				bootKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				bootCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "boot-cert"}, bootKey)
				bootCrt, err := testServers.CA.Service.SignCertificate(ctx, services.SignCertificateInput{
					CAID:              bootstrapCA.ID,
					CertRequest:       (*models.X509CertificateRequest)(bootCsr),
					IssuanceProfileID: bootstrapCA.ProfileID,
				})
				if err != nil {
					t.Fatalf("could not sign Bootstrap Certificate: %s", err)
				}

				// 2-cert chain exceeds the limit of 1: the chain is trimmed to [leafCert].
				// Enrollment should still succeed because the leaf cert is valid.
				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates: []*x509.Certificate{
						(*x509.Certificate)(bootCrt.Certificate),
						(*x509.Certificate)(bootstrapCA.Certificate.Certificate),
					},
					PrivateKey:         bootKey,
					InsecureSkipVerify: true,
				}

				deviceID := fmt.Sprintf("enrolled-device-%s", uuid.NewV7().String())
				enrollKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, enrollKey)

				enrollCRT, err := estCli.Enroll(ctx, enrollCSR)
				if err != nil {
					t.Fatalf("unexpected error while enrolling: %s", err)
				}

				return (*x509.Certificate)(enrollCA.Certificate.Certificate), enrollCRT, enrollKey, nil
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err != nil {
					t.Fatalf("unexpected error: %s", err)
				}

				priv, ok := key.(*ecdsa.PrivateKey)
				if !ok {
					t.Fatalf("could not cast priv key into ECDSA")
				}

				valid, err := chelpers.ValidateCertAndPrivKey(cert, nil, priv)
				if err != nil {
					t.Fatalf("could not validate cert and key. Got error: %s", err)
				}

				if !valid {
					t.Fatalf("private key does not match public key")
				}

				if err = helpers.ValidateCertificate(caCert, cert, true); err != nil {
					t.Fatalf("could not validate certificate with CA: %s", err)
				}
			},
		},
		{
			// ChainLevelValidation=1 with a 2-cert chain where the leaf cert is signed by an
			// intermediate CA (not directly by the ValidationCA). After trimming to 1, only
			// [leafCert] remains but ValidateCertificates(bootstrapCA, [leafCert]) fails
			// because bootstrapCA did not sign the leaf. Enrollment must be rejected.
			name: "Err/ChainLevelValidation=1/TrimmedChainLeafInvalidAfterTrim",
			run: func() (caCert, cert *x509.Certificate, key any, err error) {
				bootstrapCA, err := createCA("boot", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create bootstrap CA: %s", err)
				}

				// intermediateCA is a separate CA whose cert was signed by bootstrapCA but is
				// NOT one of the ValidationCAs. We want the leaf to be signed by intermediateCA.
				intermediateCA, err := createCA("intermediate", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create intermediate CA: %s", err)
				}

				enrollCA, err := createCA("enroll", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create Enrollment CA: %s", err)
				}

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ChainLevelValidation = 1
					// Only bootstrapCA is trusted — intermediateCA is NOT in ValidationCAs.
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = []string{
						bootstrapCA.ID,
					}
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				// Sign the leaf cert with intermediateCA (not with bootstrapCA).
				leafKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				leafCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "leaf-cert"}, leafKey)
				leafCrt, err := testServers.CA.Service.SignCertificate(ctx, services.SignCertificateInput{
					CAID:              intermediateCA.ID,
					CertRequest:       (*models.X509CertificateRequest)(leafCsr),
					IssuanceProfileID: intermediateCA.ProfileID,
				})
				if err != nil {
					t.Fatalf("could not sign leaf certificate with intermediate CA: %s", err)
				}

				// 2-cert chain: [leafCert, intermediateCA]. ChainLevelValidation=1 trims it to
				// [leafCert]. ValidateCertificates(bootstrapCA, [leafCert]) then fails because
				// the leaf was not issued by bootstrapCA — enrollment must be rejected.
				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates: []*x509.Certificate{
						(*x509.Certificate)(leafCrt.Certificate),
						(*x509.Certificate)(intermediateCA.Certificate.Certificate),
					},
					PrivateKey:         leafKey,
					InsecureSkipVerify: true,
				}

				deviceID := fmt.Sprintf("enrolled-device-%s", uuid.NewV7().String())
				enrollKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, enrollKey)

				_, err = estCli.Enroll(ctx, enrollCSR)
				return nil, nil, nil, err
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err == nil {
					t.Fatalf("expected enrollment to be rejected after chain trimming, but got no error")
				}
				expectedErr := "invalid certificate"
				if !strings.Contains(err.Error(), expectedErr) {
					t.Fatalf("error should contain %q. Got: %s", expectedErr, err.Error())
				}
			},
		},
		{
			// ChainLevelValidation=2 with a 3-cert chain (exceeds the limit).
			// Condition (len(clientCerts)=3 > ChainLevelValidation=2) is true, so the chain
			// is trimmed to [leafCert, intermediateCert]. The leaf cert is still valid against
			// the bootstrap CA, so enrollment succeeds.
			name: "OK/ChainLevelValidation=2/TrimmedChainFrom3",
			run: func() (caCert, cert *x509.Certificate, key any, err error) {
				bootstrapCA, err := createCA("boot", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create bootstrap CA: %s", err)
				}

				enrollCA, err := createCA("enroll", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create Enrollment CA: %s", err)
				}

				// An extra CA used as a third chain entry to exceed ChainLevelValidation=2.
				extraCA, err := createCA("extra", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create extra CA: %s", err)
				}

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ChainLevelValidation = 2
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = []string{
						bootstrapCA.ID,
					}
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				bootKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				bootCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "boot-cert"}, bootKey)
				bootCrt, err := testServers.CA.Service.SignCertificate(ctx, services.SignCertificateInput{
					CAID:              bootstrapCA.ID,
					CertRequest:       (*models.X509CertificateRequest)(bootCsr),
					IssuanceProfileID: bootstrapCA.ProfileID,
				})
				if err != nil {
					t.Fatalf("could not sign Bootstrap Certificate: %s", err)
				}

				// 3-cert chain exceeds the limit of 2: trimmed to [leafCert, bootstrapCACert].
				// Enrollment should still succeed because the leaf cert is valid.
				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates: []*x509.Certificate{
						(*x509.Certificate)(bootCrt.Certificate),
						(*x509.Certificate)(bootstrapCA.Certificate.Certificate),
						(*x509.Certificate)(extraCA.Certificate.Certificate),
					},
					PrivateKey:         bootKey,
					InsecureSkipVerify: true,
				}

				deviceID := fmt.Sprintf("enrolled-device-%s", uuid.NewV7().String())
				enrollKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, enrollKey)

				enrollCRT, err := estCli.Enroll(ctx, enrollCSR)
				if err != nil {
					t.Fatalf("unexpected error while enrolling: %s", err)
				}

				return (*x509.Certificate)(enrollCA.Certificate.Certificate), enrollCRT, enrollKey, nil
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err != nil {
					t.Fatalf("unexpected error: %s", err)
				}

				priv, ok := key.(*ecdsa.PrivateKey)
				if !ok {
					t.Fatalf("could not cast priv key into ECDSA")
				}

				valid, err := chelpers.ValidateCertAndPrivKey(cert, nil, priv)
				if err != nil {
					t.Fatalf("could not validate cert and key. Got error: %s", err)
				}

				if !valid {
					t.Fatalf("private key does not match public key")
				}

				if err = helpers.ValidateCertificate(caCert, cert, true); err != nil {
					t.Fatalf("could not validate certificate with CA: %s", err)
				}
			},
		},
		{
			name: "OK/CombinedClientCertificateAndWebhook",
			run: func() (caCert, cert *x509.Certificate, key any, err error) {
				bootstrapCA, err := createCA("boot", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create bootstrap CA: %s", err)
				}

				enrollCA, err := createCA("enroll", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create Enrollment CA: %s", err)
				}

				router, url, cleanup, err := tests.StartWebhookServer()
				if err != nil {
					t.Fatalf("could not start webhook server: %s", err)
				}
				defer cleanup()

				router.POST("/verify", func(c *gin.Context) {
					c.JSON(200, gin.H{"authorized": true})
				})

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthMode = models.ESTAuthModeClientCertificateAndWebhook
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS = models.AuthOptionsClientCertificate{
						ValidationCAs:        []string{bootstrapCA.ID},
						ChainLevelValidation: -1,
					}
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsExternalWebhook = models.WebhookCall{
						Name:   "myHook",
						Url:    url + "/verify",
						Config: insecureWebhookTestClient(),
					}
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				bootKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				bootCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "boot-cert"}, bootKey)
				bootCrt, err := testServers.CA.Service.SignCertificate(context.Background(), services.SignCertificateInput{
					CAID:              bootstrapCA.ID,
					CertRequest:       (*models.X509CertificateRequest)(bootCsr),
					IssuanceProfileID: bootstrapCA.ProfileID,
				})
				if err != nil {
					t.Fatalf("could not sign Bootstrap Certificate: %s", err)
				}

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{(*x509.Certificate)(bootCrt.Certificate)},
					PrivateKey:            bootKey,
					InsecureSkipVerify:    true,
				}

				deviceID := fmt.Sprintf("enrolled-device-%s", uuid.NewV7().String())
				enrollKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, enrollKey)

				enrollCRT, err := estCli.Enroll(context.Background(), enrollCSR)
				if err != nil {
					t.Fatalf("unexpected error while enrolling: %s", err)
				}

				return (*x509.Certificate)(enrollCA.Certificate.Certificate), enrollCRT, enrollKey, nil
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err != nil {
					t.Fatalf("unexpected error: %s", err)
				}
				if err = helpers.ValidateCertificate(caCert, cert, true); err != nil {
					t.Fatalf("could not validate certificate with CA: %s", err)
				}
			},
		},
		{
			name: "Err/CombinedClientCertificateAndWebhook-WebhookDenied",
			run: func() (caCert, cert *x509.Certificate, key any, err error) {
				bootstrapCA, err := createCA("boot", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create bootstrap CA: %s", err)
				}

				enrollCA, err := createCA("enroll", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create Enrollment CA: %s", err)
				}

				router, url, cleanup, err := tests.StartWebhookServer()
				if err != nil {
					t.Fatalf("could not start webhook server: %s", err)
				}
				defer cleanup()

				router.POST("/verify", func(c *gin.Context) {
					c.JSON(200, gin.H{"authorized": false})
				})

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthMode = models.ESTAuthModeClientCertificateAndWebhook
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS = models.AuthOptionsClientCertificate{
						ValidationCAs:        []string{bootstrapCA.ID},
						ChainLevelValidation: -1,
					}
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsExternalWebhook = models.WebhookCall{
						Name:   "myHook",
						Url:    url + "/verify",
						Config: insecureWebhookTestClient(),
					}
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				bootKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				bootCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "boot-cert"}, bootKey)
				bootCrt, err := testServers.CA.Service.SignCertificate(context.Background(), services.SignCertificateInput{
					CAID:              bootstrapCA.ID,
					CertRequest:       (*models.X509CertificateRequest)(bootCsr),
					IssuanceProfileID: bootstrapCA.ProfileID,
				})
				if err != nil {
					t.Fatalf("could not sign Bootstrap Certificate: %s", err)
				}

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{(*x509.Certificate)(bootCrt.Certificate)},
					PrivateKey:            bootKey,
					InsecureSkipVerify:    true,
				}

				deviceID := fmt.Sprintf("enrolled-device-%s", uuid.NewV7().String())
				enrollKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, enrollKey)

				_, err = estCli.Enroll(context.Background(), enrollCSR)
				return nil, nil, nil, err
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err == nil {
					t.Fatalf("expected error. Got none")
				}
				if !strings.Contains(err.Error(), "external webhook denied enrollment") {
					t.Fatalf("error should contain 'external webhook denied enrollment'. Got error %s", err.Error())
				}
			},
		},
		{
			name: "Err/CombinedClientCertificateAndWebhook-InvalidCert",
			run: func() (caCert, cert *x509.Certificate, key any, err error) {
				bootstrapCA, err := createCA("boot", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create bootstrap CA: %s", err)
				}

				differentCA, err := createCA("different", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create different CA: %s", err)
				}

				enrollCA, err := createCA("enroll", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create Enrollment CA: %s", err)
				}

				router, url, cleanup, err := tests.StartWebhookServer()
				if err != nil {
					t.Fatalf("could not start webhook server: %s", err)
				}
				defer cleanup()

				// webhook should never be reached since client certificate check fails first
				var webhookCallCount atomic.Int32
				router.POST("/verify", func(c *gin.Context) {
					webhookCallCount.Add(1)
					c.JSON(200, gin.H{"authorized": true})
				})

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthMode = models.ESTAuthModeClientCertificateAndWebhook
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS = models.AuthOptionsClientCertificate{
						// only bootstrapCA trusted, but cert will be signed by differentCA
						ValidationCAs:        []string{bootstrapCA.ID},
						ChainLevelValidation: -1,
					}
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsExternalWebhook = models.WebhookCall{
						Name:   "myHook",
						Url:    url + "/verify",
						Config: insecureWebhookTestClient(),
					}
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				// sign boot cert with differentCA (not trusted by DMS)
				bootKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				bootCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "boot-cert"}, bootKey)
				bootCrt, err := testServers.CA.Service.SignCertificate(context.Background(), services.SignCertificateInput{
					CAID:              differentCA.ID,
					CertRequest:       (*models.X509CertificateRequest)(bootCsr),
					IssuanceProfileID: differentCA.ProfileID,
				})
				if err != nil {
					t.Fatalf("could not sign Bootstrap Certificate: %s", err)
				}

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{(*x509.Certificate)(bootCrt.Certificate)},
					PrivateKey:            bootKey,
					InsecureSkipVerify:    true,
				}

				deviceID := fmt.Sprintf("enrolled-device-%s", uuid.NewV7().String())
				enrollKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, enrollKey)

				_, err = estCli.Enroll(context.Background(), enrollCSR)
				if webhookCallCount.Load() != 0 {
					t.Fatalf("webhook must not be called when client certificate validation fails first, but was called %d time(s)", webhookCallCount.Load())
				}
				return nil, nil, nil, err
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err == nil {
					t.Fatalf("expected error. Got none")
				}
			},
		},
		{
			name: "Err/CombinedClientCertificateAndWebhook-NoCert",
			run: func() (caCert, cert *x509.Certificate, key any, err error) {
				bootstrapCA, err := createCA("boot", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create bootstrap CA: %s", err)
				}

				enrollCA, err := createCA("enroll", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create Enrollment CA: %s", err)
				}

				router, url, cleanup, err := tests.StartWebhookServer()
				if err != nil {
					t.Fatalf("could not start webhook server: %s", err)
				}
				defer cleanup()

				var webhookCallCount atomic.Int32
				router.POST("/verify", func(c *gin.Context) {
					webhookCallCount.Add(1)
					c.JSON(200, gin.H{"authorized": true})
				})

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthMode = models.ESTAuthModeClientCertificateAndWebhook
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS = models.AuthOptionsClientCertificate{
						ValidationCAs:        []string{bootstrapCA.ID},
						ChainLevelValidation: -1,
					}
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsExternalWebhook = models.WebhookCall{
						Name:   "myHook",
						Url:    url + "/verify",
						Config: insecureWebhookTestClient(),
					}
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				// enroll with no client certificate - should be rejected at client certificate step
				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{},
					PrivateKey:            nil,
					InsecureSkipVerify:    true,
				}

				enrollKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "device-no-cert"}, enrollKey)

				_, err = estCli.Enroll(context.Background(), enrollCSR)
				if webhookCallCount.Load() != 0 {
					t.Fatalf("webhook must not be called when client certificate validation fails first, but was called %d time(s)", webhookCallCount.Load())
				}
				return nil, nil, nil, err
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err == nil {
					t.Fatalf("expected error. Got none")
				}
			},
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			tc.resultCheck(tc.run())
		})
	}
}

func TestESTGetCACerts(t *testing.T) {
	dmsMgr, testServers, err := StartDMSManagerServiceTestServer(t)
	if err != nil {
		t.Fatalf("could not create DMS Manager test server: %s", err)
	}

	createCA := func(name string, lifespan string, issuance string) (*models.CACertificate, error) {
		lifespanCABootDur, _ := models.ParseDuration(lifespan)
		issuanceCABootDur, _ := models.ParseDuration(issuance)
		profile, err := testServers.CA.Service.CreateIssuanceProfile(context.Background(), services.CreateIssuanceProfileInput{
			Profile: models.IssuanceProfile{
				Validity: models.Validity{Type: models.Duration, Duration: (models.TimeDuration)(issuanceCABootDur)},
			},
		})
		if err != nil {
			t.Fatalf("could not create issuance profile: %s", err)
		}

		return testServers.CA.Service.CreateCA(context.Background(), services.CreateCAInput{
			KeyMetadata:  models.KeyMetadata{Type: models.KeyType(x509.ECDSA), Bits: 224},
			Subject:      models.Subject{CommonName: name},
			CAExpiration: models.Validity{Type: models.Duration, Duration: (models.TimeDuration)(lifespanCABootDur)},
			ProfileID:    profile.ID,
			Metadata:     map[string]any{},
		})
	}
	enrollCA, err := createCA("enroll", "1y", "4w")
	if err != nil {
		t.Fatalf("could not create the enrollment CA: %s", err)
	}
	caMm, err := createCA("managedCA", "10m", "5m")

	if err != nil {
		t.Fatalf("unexpected error while creating the CA: %s", err)
	}

	createDMS := func(modifier func(in *services.CreateDMSInput)) (*models.DMS, error) {
		input := services.CreateDMSInput{
			ID:       uuid.NewV7().String(),
			Name:     "MyIotFleet",
			Metadata: map[string]any{},
			Settings: models.DMSSettings{
				EnrollmentSettings: models.EnrollmentSettings{
					EnrollmentProtocol: models.EST,
					EnrollmentCA:       "",
					EnrollmentOptionsESTRFC7030: models.EnrollmentOptionsESTRFC7030{
						AuthMode: models.ESTAuthModeClientCertificate,
						AuthOptionsMTLS: models.AuthOptionsClientCertificate{
							ChainLevelValidation: -1,
							ValidationCAs:        []string{},
						},
					},
					DeviceProvisionProfile: models.DeviceProvisionProfile{
						Icon:      "BiSolidCreditCardFront",
						IconColor: "#25ee32-#222222",
						Metadata:  map[string]any{},
						Tags:      []string{"iot", "testdms", "cloud"},
					},
					RegistrationMode:            models.JITP,
					EnableReplaceableEnrollment: true,
					VerifyCSRSignature:          true,
				},
				ReEnrollmentSettings: models.ReEnrollmentSettings{
					ReEnrollmentDelta:           models.TimeDuration(time.Hour),
					EnableExpiredRenewal:        true,
					PreventiveReEnrollmentDelta: models.TimeDuration(time.Minute * 3),
					CriticalReEnrollmentDelta:   models.TimeDuration(time.Minute * 2),
				},
				CADistributionSettings: models.CADistributionSettings{
					IncludeLamassuSystemCA: true,
					IncludeEnrollmentCA:    true,
					ManagedCAs:             []string{},
				},
			},
		}
		modifier(&input)

		return dmsMgr.Service.CreateDMS(context.Background(), input)
	}

	createDMS(func(in *services.CreateDMSInput) {
		// Create DMS without modifications on the base config
	})
	var testcases = []struct {
		name        string
		run         func() (caCerts []*x509.Certificate, err error)
		resultCheck func(caCerts []*x509.Certificate, err error)
	}{
		{
			name: "Err/DmsNotExist",
			run: func() (caCert []*x509.Certificate, err error) {

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: "test",
					InsecureSkipVerify:    true,
				}

				_, err = estCli.CACerts(context.Background())

				return nil, err
			},
			resultCheck: func(caCerts []*x509.Certificate, err error) {
				if err == nil {
					t.Fatalf("should've got error but got none")
				}
			},
		},
		{
			name: "OK/IncludeLamassuSystemCA",
			run: func() (caCert []*x509.Certificate, err error) {

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.CADistributionSettings.IncludeEnrollmentCA = false
					in.Settings.CADistributionSettings.IncludeLamassuSystemCA = true
				})
				if err != nil {
					t.Fatalf("unexpected error while creating the DMS: %s", err)
				}

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					InsecureSkipVerify:    true,
				}

				caCerts, err := estCli.CACerts(context.Background())

				return caCerts, err
			},
			resultCheck: func(caCerts []*x509.Certificate, err error) {
				if err != nil {
					t.Fatalf("should've not got error but got an error")
				}
				if len(caCerts) != 1 {
					t.Fatalf("should've got only one cacert")
				}
			},
		},
		{
			name: "OK/IncludeEnrollmentCA",
			run: func() (caCert []*x509.Certificate, err error) {
				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.CADistributionSettings.IncludeEnrollmentCA = true
					in.Settings.CADistributionSettings.IncludeLamassuSystemCA = false
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
				})
				if err != nil {
					t.Fatalf("unexpected error while creating the DMS: %s", err)
				}

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					InsecureSkipVerify:    true,
				}

				caCerts, err := estCli.CACerts(context.Background())

				return caCerts, err
			},
			resultCheck: func(caCerts []*x509.Certificate, err error) {
				if err != nil {
					t.Fatalf("should've not got error but got an error")
				}
				if len(caCerts) != 1 {
					t.Fatalf("should've got only one cacert")
				}

				contains := slices.ContainsFunc(caCerts, func(caCert *x509.Certificate) bool {
					return chelpers.CertificateToPEM(caCert) == chelpers.CertificateToPEM((*x509.Certificate)(enrollCA.Certificate.Certificate))
				})
				if contains != true {
					t.Fatalf("the enrollment ca´s certificate has not been received as cacert")
				}
			},
		},
		{
			name: "OK/IncludingManagedCA",
			run: func() (caCert []*x509.Certificate, err error) {

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.CADistributionSettings.ManagedCAs = []string{caMm.ID}
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
				})
				if err != nil {
					t.Fatalf("unexpected error while creating the DMS: %s", err)
				}

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					InsecureSkipVerify:    true,
				}

				caCerts, err := estCli.CACerts(context.Background())

				return caCerts, err
			},
			resultCheck: func(caCerts []*x509.Certificate, err error) {

				if err != nil {
					t.Fatalf("should've nor got error but got an error")
				}
				if len(caCerts) != 3 {
					t.Fatalf("should've got three cacerts")
				}

				contains := slices.ContainsFunc(caCerts, func(caCert *x509.Certificate) bool {
					return chelpers.CertificateToPEM(caCert) == chelpers.CertificateToPEM((*x509.Certificate)(enrollCA.Certificate.Certificate))
				})
				if contains != true {
					t.Fatalf("the enrollment ca´s certificate has not been received as cacert")
				}

				containsMa := slices.ContainsFunc(caCerts, func(caCert *x509.Certificate) bool {
					return chelpers.CertificateToPEM(caCert) == chelpers.CertificateToPEM((*x509.Certificate)(caMm.Certificate.Certificate))
				})
				if containsMa != true {
					t.Fatalf("the managed ca´s certificate has not been received as cacert")
				}
			},
		},
	}
	for _, tc := range testcases {

		t.Run(tc.name, func(t *testing.T) {
			tc.resultCheck(tc.run())
		})
	}
}

func TestESTServerKeyGen(t *testing.T) {
	// t.Parallel()
	ctx := context.Background()

	dmsMgr, testServers, err := StartDMSManagerServiceTestServer(t)
	if err != nil {
		t.Fatalf("could not create DMS Manager test server: %s", err)
	}

	createCA := func(name string, lifespan string, issuance string) (*models.CACertificate, error) {
		lifespanCABootDur, _ := models.ParseDuration(lifespan)
		issuanceCABootDur, _ := models.ParseDuration(issuance)
		profile, err := testServers.CA.Service.CreateIssuanceProfile(context.Background(), services.CreateIssuanceProfileInput{
			Profile: models.IssuanceProfile{
				Validity: models.Validity{Type: models.Duration, Duration: (models.TimeDuration)(issuanceCABootDur)},
			},
		})
		if err != nil {
			t.Fatalf("could not create issuance profile: %s", err)
		}
		return testServers.CA.Service.CreateCA(context.Background(), services.CreateCAInput{
			KeyMetadata:  models.KeyMetadata{Type: models.KeyType(x509.ECDSA), Bits: 224},
			Subject:      models.Subject{CommonName: name},
			CAExpiration: models.Validity{Type: models.Duration, Duration: (models.TimeDuration)(lifespanCABootDur)},
			ProfileID:    profile.ID,
			Metadata:     map[string]any{},
		})
	}

	createDMS := func(modifier func(in *services.CreateDMSInput)) (*models.DMS, error) {
		input := services.CreateDMSInput{
			ID:       uuid.NewV7().String(),
			Name:     "MyIotFleet",
			Metadata: map[string]any{},
			Settings: models.DMSSettings{
				ServerKeyGen: models.ServerKeyGenSettings{
					Enabled: true,
					Key: models.ServerKeyGenKey{
						Type: models.KeyType(x509.RSA),
						Bits: 2048,
					},
				},
				EnrollmentSettings: models.EnrollmentSettings{
					EnrollmentProtocol: models.EST,
					EnrollmentOptionsESTRFC7030: models.EnrollmentOptionsESTRFC7030{
						AuthMode: models.ESTAuthModeClientCertificate,
						AuthOptionsMTLS: models.AuthOptionsClientCertificate{
							ChainLevelValidation: -1,
							ValidationCAs:        []string{},
						},
					},
					DeviceProvisionProfile: models.DeviceProvisionProfile{
						Icon:      "BiSolidCreditCardFront",
						IconColor: "#25ee32-#222222",
						Metadata:  map[string]any{},
						Tags:      []string{"iot", "testdms", "cloud"},
					},
					RegistrationMode:            models.JITP,
					EnableReplaceableEnrollment: true,
					VerifyCSRSignature:          true,
				},
				ReEnrollmentSettings: models.ReEnrollmentSettings{
					ReEnrollmentDelta:           models.TimeDuration(time.Hour),
					EnableExpiredRenewal:        true,
					PreventiveReEnrollmentDelta: models.TimeDuration(time.Minute * 3),
					CriticalReEnrollmentDelta:   models.TimeDuration(time.Minute * 2),
				},
				CADistributionSettings: models.CADistributionSettings{
					IncludeLamassuSystemCA: true,
					IncludeEnrollmentCA:    true,
					ManagedCAs:             []string{},
				},
			},
		}

		modifier(&input)

		return dmsMgr.Service.CreateDMS(ctx, input)
	}

	var testcases = []struct {
		name        string
		run         func() (caCert *x509.Certificate, cert *x509.Certificate, csr *x509.CertificateRequest, key any, err error)
		resultCheck func(caCert *x509.Certificate, cert *x509.Certificate, csr *x509.CertificateRequest, key any, err error)
	}{
		{
			name: "OK/ECDSA-256",
			run: func() (caCert *x509.Certificate, cert *x509.Certificate, csr *x509.CertificateRequest, key any, err error) {
				bootstrapCA, err := createCA("boot", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create bootstrap CA: %s", err)
				}

				enrollCA, err := createCA("enroll", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create Enrollment CA: %s", err)
				}

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.ServerKeyGen.Key = models.ServerKeyGenKey{
						Type: models.KeyType(x509.ECDSA),
						Bits: 256,
					}
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = []string{
						bootstrapCA.ID,
					}
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				bootKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				bootCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "boot-cert"}, bootKey)
				bootCrt, err := testServers.CA.Service.SignCertificate(context.Background(), services.SignCertificateInput{
					CAID:              bootstrapCA.ID,
					CertRequest:       (*models.X509CertificateRequest)(bootCsr),
					IssuanceProfileID: bootstrapCA.ProfileID,
				})
				if err != nil {
					t.Fatalf("could not sign Bootstrap Certificate: %s", err)
				}

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{(*x509.Certificate)(bootCrt.Certificate)},
					PrivateKey:            bootKey,
					InsecureSkipVerify:    true,
				}

				//Generate a "generic" key pair
				genericKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				deviceID := fmt.Sprintf("skeygen-enrolled-device-%s", uuid.NewV7().String())
				enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, genericKey)

				enrollCRT, enrollKey, err := estCli.ServerKeyGen(ctx, enrollCSR)
				if err != nil {
					t.Fatalf("unexpected error while enrolling: %s", err)
				}

				assert.Equal(t, deviceID, enrollCRT.Subject.CommonName)

				serverKeyGen, err := x509.ParsePKCS8PrivateKey(enrollKey)
				if err != nil {
					t.Fatalf("unexpected error while parsing server generated key: %s", err)
				}

				return (*x509.Certificate)(enrollCA.Certificate.Certificate), enrollCRT, enrollCSR, serverKeyGen, nil
			},
			resultCheck: func(caCert, cert *x509.Certificate, csr *x509.CertificateRequest, key any, err error) {
				if err != nil {
					t.Fatalf("unexpected error: %s", err)
				}

				serverKeyGen, ok := key.(*ecdsa.PrivateKey)
				if !ok {
					t.Fatalf("unexpected key type. Expected an ECDSA Key")
				}

				if serverKeyGen.Curve != elliptic.P256() {
					t.Fatalf("unexpected key size. Expected an 256 key size")
				}

				valid, err := chelpers.ValidateCertAndPrivKey(cert, nil, serverKeyGen)
				if err != nil {
					t.Fatalf("could not validate cert and key. Got error: %s", err)
				}

				if !valid {
					t.Fatalf("private key does not match public key")
				}

				if err = helpers.ValidateCertificate(caCert, cert, true); err != nil {
					t.Fatalf("could not validate certificate with CA: %s", err)
				}

				csrPubDerBytes, _ := x509.MarshalPKIXPublicKey(csr.PublicKey)
				crtPubDerBytes, _ := x509.MarshalPKIXPublicKey(cert.PublicKey)
				assert.False(t, bytes.Equal(csrPubDerBytes, crtPubDerBytes), "CSR and Cert public keys should not be the same")

			},
		},
		{
			name: "OK/RSA-3072",
			run: func() (caCert *x509.Certificate, cert *x509.Certificate, csr *x509.CertificateRequest, key any, err error) {
				bootstrapCA, err := createCA("boot", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create bootstrap CA: %s", err)
				}

				enrollCA, err := createCA("enroll", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create Enrollment CA: %s", err)
				}

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.ServerKeyGen.Key = models.ServerKeyGenKey{
						Type: models.KeyType(x509.RSA),
						Bits: 3072,
					}

					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = []string{
						bootstrapCA.ID,
					}
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				bootKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				bootCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "boot-cert"}, bootKey)
				bootCrt, err := testServers.CA.Service.SignCertificate(context.Background(), services.SignCertificateInput{
					CAID:              bootstrapCA.ID,
					CertRequest:       (*models.X509CertificateRequest)(bootCsr),
					IssuanceProfileID: bootstrapCA.ProfileID,
				})
				if err != nil {
					t.Fatalf("could not sign Bootstrap Certificate: %s", err)
				}

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{(*x509.Certificate)(bootCrt.Certificate)},
					PrivateKey:            bootKey,
					InsecureSkipVerify:    true,
				}

				//Generate a "generic" key pair
				genericKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				deviceID := fmt.Sprintf("skeygen-enrolled-device-%s", uuid.NewV7().String())
				enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, genericKey)

				enrollCRT, enrollKey, err := estCli.ServerKeyGen(ctx, enrollCSR)
				if err != nil {
					t.Fatalf("unexpected error while enrolling: %s", err)
				}

				serverKeyGen, err := x509.ParsePKCS8PrivateKey(enrollKey)
				if err != nil {
					t.Fatalf("unexpected error while parsing server generated key: %s", err)
				}

				return (*x509.Certificate)(enrollCA.Certificate.Certificate), enrollCRT, enrollCSR, serverKeyGen, nil
			},
			resultCheck: func(caCert, cert *x509.Certificate, csr *x509.CertificateRequest, key any, err error) {
				if err != nil {
					t.Fatalf("unexpected error: %s", err)
				}

				serverKeyGen, ok := key.(*rsa.PrivateKey)
				if !ok {
					t.Fatalf("unexpected key type. Expected an ECDSA Key")
				}

				if serverKeyGen.N.BitLen() != 3072 {
					t.Fatalf("unexpected key size. Expected an 256 key size")
				}

				valid, err := chelpers.ValidateCertAndPrivKey(cert, serverKeyGen, nil)
				if err != nil {
					t.Fatalf("could not validate cert and key. Got error: %s", err)
				}

				if !valid {
					t.Fatalf("private key does not match public key")
				}

				if err = helpers.ValidateCertificate(caCert, cert, true); err != nil {
					t.Fatalf("could not validate certificate with CA: %s", err)
				}

				csrPubDerBytes, _ := x509.MarshalPKIXPublicKey(csr.PublicKey)
				crtPubDerBytes, _ := x509.MarshalPKIXPublicKey(cert.PublicKey)
				assert.False(t, bytes.Equal(csrPubDerBytes, crtPubDerBytes), "CSR and Cert public keys should not be the same")
			},
		},
		{
			name: "Err/KeyGenConfigMissing",
			run: func() (caCert *x509.Certificate, cert *x509.Certificate, csr *x509.CertificateRequest, key any, err error) {
				bootstrapCA, err := createCA("boot", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create bootstrap CA: %s", err)
				}

				enrollCA, err := createCA("enroll", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create Enrollment CA: %s", err)
				}

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.ServerKeyGen = models.ServerKeyGenSettings{}
					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = []string{
						bootstrapCA.ID,
					}
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				bootKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				bootCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "boot-cert"}, bootKey)
				bootCrt, err := testServers.CA.Service.SignCertificate(ctx, services.SignCertificateInput{
					CAID:              bootstrapCA.ID,
					CertRequest:       (*models.X509CertificateRequest)(bootCsr),
					IssuanceProfileID: bootstrapCA.ProfileID,
				})
				if err != nil {
					t.Fatalf("could not sign Bootstrap Certificate: %s", err)
				}

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{(*x509.Certificate)(bootCrt.Certificate)},
					PrivateKey:            bootKey,
					InsecureSkipVerify:    true,
				}

				//Generate a "generic" key pair
				genericKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				deviceID := fmt.Sprintf("skeygen-enrolled-device-%s", uuid.NewV7().String())
				enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, genericKey)

				_, _, err = estCli.ServerKeyGen(ctx, enrollCSR)

				return (*x509.Certificate)(enrollCA.Certificate.Certificate), nil, nil, nil, err
			},
			resultCheck: func(caCert, cert *x509.Certificate, csr *x509.CertificateRequest, key any, err error) {
				if err == nil {
					t.Fatalf("Error is expected")
				}

				assert.Contains(t, err.Error(), "server key generation not enabled")
			},
		},
		{
			name: "Err/KeyGenDisabled",
			run: func() (caCert *x509.Certificate, cert *x509.Certificate, csr *x509.CertificateRequest, key any, err error) {
				bootstrapCA, err := createCA("boot", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create bootstrap CA: %s", err)
				}

				enrollCA, err := createCA("enroll", "1y", "1m")
				if err != nil {
					t.Fatalf("could not create Enrollment CA: %s", err)
				}

				dms, err := createDMS(func(in *services.CreateDMSInput) {
					in.Settings.ServerKeyGen.Enabled = false

					in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
					in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = []string{
						bootstrapCA.ID,
					}
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				bootKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				bootCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "boot-cert"}, bootKey)
				bootCrt, err := testServers.CA.Service.SignCertificate(ctx, services.SignCertificateInput{
					CAID:              bootstrapCA.ID,
					CertRequest:       (*models.X509CertificateRequest)(bootCsr),
					IssuanceProfileID: bootstrapCA.ProfileID,
				})
				if err != nil {
					t.Fatalf("could not sign Bootstrap Certificate: %s", err)
				}

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{(*x509.Certificate)(bootCrt.Certificate)},
					PrivateKey:            bootKey,
					InsecureSkipVerify:    true,
				}

				//Generate a "generic" key pair
				genericKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
				deviceID := fmt.Sprintf("skeygen-enrolled-device-%s", uuid.NewV7().String())
				enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, genericKey)

				_, _, err = estCli.ServerKeyGen(ctx, enrollCSR)

				return (*x509.Certificate)(enrollCA.Certificate.Certificate), nil, nil, nil, err
			},
			resultCheck: func(caCert, cert *x509.Certificate, csr *x509.CertificateRequest, key any, err error) {
				if err == nil {
					t.Fatalf("Error is expected")
				}

				assert.Contains(t, err.Error(), "server key generation not enabled")
			},
		},
	}

	for _, tc := range testcases {

		t.Run(tc.name, func(t *testing.T) {
			tc.resultCheck(tc.run())
		})
	}
}

func TestESTReEnroll(t *testing.T) {
	// t.Parallel()
	dmsMgr, testServers, err := StartDMSManagerServiceTestServer(t)
	if err != nil {
		t.Fatalf("could not create DMS Manager test server: %s", err)
	}

	createCA := func(name string, lifespan string, issuance string) (*models.CACertificate, error) {
		lifespanCABootDur, _ := models.ParseDuration(lifespan)
		issuanceCABootDur, _ := models.ParseDuration(issuance)
		profile, err := testServers.CA.Service.CreateIssuanceProfile(context.Background(), services.CreateIssuanceProfileInput{
			Profile: models.IssuanceProfile{
				Validity: models.Validity{Type: models.Duration, Duration: (models.TimeDuration)(issuanceCABootDur)},
			},
		})
		if err != nil {
			t.Fatalf("could not create issuance profile: %s", err)
		}

		return testServers.CA.Service.CreateCA(context.Background(), services.CreateCAInput{
			KeyMetadata:  models.KeyMetadata{Type: models.KeyType(x509.ECDSA), Bits: 224},
			Subject:      models.Subject{CommonName: name},
			CAExpiration: models.Validity{Type: models.Duration, Duration: (models.TimeDuration)(lifespanCABootDur)},
			ProfileID:    profile.ID,
			Metadata:     map[string]any{},
		})
	}

	createDMS := func(modifier func(in *services.CreateDMSInput)) (*models.DMS, error) {
		input := services.CreateDMSInput{
			ID:       uuid.NewV7().String(),
			Name:     "MyIotFleet",
			Metadata: map[string]any{},
			Settings: models.DMSSettings{
				EnrollmentSettings: models.EnrollmentSettings{
					EnrollmentProtocol: models.EST,
					EnrollmentOptionsESTRFC7030: models.EnrollmentOptionsESTRFC7030{
						AuthMode: models.ESTAuthModeClientCertificate,
						AuthOptionsMTLS: models.AuthOptionsClientCertificate{
							ChainLevelValidation: -1,
							ValidationCAs:        []string{},
						},
					},
					DeviceProvisionProfile: models.DeviceProvisionProfile{
						Icon:      "BiSolidCreditCardFront",
						IconColor: "#25ee32-#222222",
						Metadata:  map[string]any{},
						Tags:      []string{"iot", "testdms", "cloud"},
					},
					RegistrationMode:            models.JITP,
					EnableReplaceableEnrollment: true,
					VerifyCSRSignature:          true,
				},
				ReEnrollmentSettings: models.ReEnrollmentSettings{
					ReEnrollmentOptionsESTRFC7030: models.EnrollmentOptionsESTRFC7030{
						AuthMode: models.ESTAuthModeClientCertificate,
					},
					RevokeOnReEnrollment:        true,
					ReEnrollmentDelta:           models.TimeDuration(time.Hour),
					EnableExpiredRenewal:        true,
					PreventiveReEnrollmentDelta: models.TimeDuration(time.Minute * 3),
					CriticalReEnrollmentDelta:   models.TimeDuration(time.Minute * 2),
				},
				CADistributionSettings: models.CADistributionSettings{
					IncludeLamassuSystemCA: true,
					IncludeEnrollmentCA:    true,
					ManagedCAs:             []string{},
				},
			},
		}

		modifier(&input)

		return dmsMgr.Service.CreateDMS(context.Background(), input)
	}

	prepReenrollScenario := func(dmsModifier func(in *services.CreateDMSInput), enrollDur string) (dms *models.DMS, enrollmentCA, deviceCert *x509.Certificate, deviceKey any) {
		bootstrapCA, err := createCA("boot", "1y", "1m")
		if err != nil {
			t.Fatalf("could not create bootstrap CA: %s", err)
		}

		enrollCA, err := createCA("enroll", "1y", enrollDur)
		if err != nil {
			t.Fatalf("could not create Enrollment CA: %s", err)
		}

		dms, err = createDMS(func(in *services.CreateDMSInput) {
			in.Settings.EnrollmentSettings.EnrollmentCA = enrollCA.ID
			in.Settings.EnrollmentSettings.EnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = []string{
				bootstrapCA.ID,
			}
			dmsModifier(in)
		})
		if err != nil {
			t.Fatalf("could not create DMS: %s", err)
		}

		bootKey, _ := chelpers.GenerateECDSAKey(elliptic.P224())
		bootCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "boot-cert"}, bootKey)
		bootCrt, err := testServers.CA.Service.SignCertificate(context.Background(), services.SignCertificateInput{
			CAID:              bootstrapCA.ID,
			CertRequest:       (*models.X509CertificateRequest)(bootCsr),
			IssuanceProfileID: bootstrapCA.ProfileID,
		})
		if err != nil {
			t.Fatalf("could not sign Bootstrap Certificate: %s", err)
		}

		estCli := est.Client{
			Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
			AdditionalPathSegment: dms.ID,
			Certificates:          []*x509.Certificate{(*x509.Certificate)(bootCrt.Certificate)},
			PrivateKey:            bootKey,
			InsecureSkipVerify:    true,
		}

		deviceID := fmt.Sprintf("enrolled-device-%s", uuid.NewV7().String())
		enrollKey, _ := chelpers.GenerateRSAKey(2048)
		enrollCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, enrollKey)

		enrollCRT, err := estCli.Enroll(context.Background(), enrollCSR)
		if err != nil {
			t.Fatalf("unexpected error while enrolling: %s", err)
		}

		return dms, (*x509.Certificate)(enrollCA.Certificate.Certificate), enrollCRT, enrollKey
	}

	checkReEnroll := func(tc *testing.T, caCert, cert *x509.Certificate, key any) {
		if err != nil {
			tc.Fatalf("unexpected error: %s", err)
		}

		priv, ok := key.(*rsa.PrivateKey)
		if !ok {
			tc.Fatalf("could not cast priv key into RSA")
		}

		valid, err := chelpers.ValidateCertAndPrivKey(cert, priv, nil)
		if err != nil {
			tc.Fatalf("could not validate cert and key. Got error: %s", err)
		}

		if !valid {
			tc.Fatalf("private key does not match public key")
		}

		if err = helpers.ValidateCertificate(caCert, cert, true); err != nil {
			tc.Fatalf("could not validate certificate with CA: %s", err)
		}
	}

	var testcases = []struct {
		name        string
		run         func() (caCert *x509.Certificate, cert *x509.Certificate, key any, err error)
		resultCheck func(caCert *x509.Certificate, cert *x509.Certificate, key any, err error)
	}{
		{
			name: "OK",
			run: func() (caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				dms, enrollmentCA, deviceCrt, deviceKey := prepReenrollScenario(
					func(in *services.CreateDMSInput) {
						in.Settings.ReEnrollmentSettings.ReEnrollmentDelta = models.TimeDuration(time.Hour)
					},
					"1m",
				)

				newCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceCrt.Subject.CommonName}, deviceKey)

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{deviceCrt},
					PrivateKey:            deviceKey,
					InsecureSkipVerify:    true,
				}

				reEnrollCRT, err := estCli.Reenroll(context.Background(), newCsr)
				if err != nil {
					t.Fatalf("unexpected error while enrolling: %s", err)
				}

				return enrollmentCA, reEnrollCRT, deviceKey, err
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err != nil {
					t.Fatalf("unexpected error: %s", err)
				}
				checkReEnroll(t, caCert, cert, key)
			},
		},
		{
			name: "OK/EnrollCAWithoutValidationCAs",
			run: func() (caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				dms, enrollmentCA, deviceCrt, deviceKey := prepReenrollScenario(
					func(in *services.CreateDMSInput) {
						in.Settings.ReEnrollmentSettings.ReEnrollmentDelta = models.TimeDuration(time.Hour)
						in.Settings.ReEnrollmentSettings.ReEnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = nil
					},
					"1m",
				)

				newCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceCrt.Subject.CommonName}, deviceKey)

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{deviceCrt},
					PrivateKey:            deviceKey,
					InsecureSkipVerify:    true,
				}

				reEnrollCRT, err := estCli.Reenroll(context.Background(), newCsr)
				if err != nil {
					t.Fatalf("unexpected error while reenrolling: %s", err)
				}

				return enrollmentCA, reEnrollCRT, deviceKey, err
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err != nil {
					t.Fatalf("unexpected error: %s", err)
				}
				checkReEnroll(t, caCert, cert, key)
			},
		},
		{
			name: "OK/EnrollCAWithValidationCAsDefined",
			run: func() (caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				otherCA, err := createCA(fmt.Sprintf("other-ca-%s", uuid.NewV7().String()), "5y", "1y")
				if err != nil {
					t.Fatalf("could not create validation CA: %s", err)
				}

				// The device certificate is issued by the enrollment CA, which is not listed in ValidationCAs.
				dms, enrollmentCA, deviceCrt, deviceKey := prepReenrollScenario(
					func(in *services.CreateDMSInput) {
						in.Settings.ReEnrollmentSettings.ReEnrollmentDelta = models.TimeDuration(time.Hour)
						in.Settings.ReEnrollmentSettings.ReEnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = []string{otherCA.ID}
					},
					"1m",
				)

				newCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceCrt.Subject.CommonName}, deviceKey)

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{deviceCrt},
					PrivateKey:            deviceKey,
					InsecureSkipVerify:    true,
				}

				reEnrollCRT, err := estCli.Reenroll(context.Background(), newCsr)
				if err != nil {
					t.Fatalf("unexpected error while reenrolling: %s", err)
				}

				return enrollmentCA, reEnrollCRT, deviceKey, err
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err != nil {
					t.Fatalf("unexpected error: %s", err)
				}
				checkReEnroll(t, caCert, cert, key)
			},
		},
		{
			name: "OK/RAUpdate-ReenrollWithOldAndNewCerts",
			run: func() (caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				// 1. Regular enrollment: the device certificate is issued by the original enrollment CA.
				dms, oldEnrollCA, oldDeviceCrt, deviceKey := prepReenrollScenario(
					func(in *services.CreateDMSInput) {
						in.Settings.ReEnrollmentSettings.ReEnrollmentDelta = models.TimeDuration(time.Hour)
						in.Settings.ReEnrollmentSettings.EnableExpiredRenewal = false
					},
					"5m",
				)
				oldEnrollCAID := dms.Settings.EnrollmentSettings.EnrollmentCA

				// 2. Create the new CA.
				newCA, err := createCA(fmt.Sprintf("new-enroll-ca-%s", uuid.NewV7().String()), "5y", "5m")
				if err != nil {
					t.Fatalf("could not create new enrollment CA: %s", err)
				}
				newCACert := (*x509.Certificate)(newCA.Certificate.Certificate)

				// 3. Switch the enrollment CA to the new CA and trust the old one for re-enrollment.
				dms.Settings.EnrollmentSettings.EnrollmentCA = newCA.ID
				dms.Settings.ReEnrollmentSettings.ReEnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = []string{oldEnrollCAID}
				dms, err = dmsMgr.HttpDeviceManagerSDK.UpdateDMS(context.Background(), services.UpdateDMSInput{
					ID:       dms.ID,
					Name:     dms.Name,
					Metadata: dms.Metadata,
					Settings: &dms.Settings,
				})
				if err != nil {
					t.Fatalf("could not update DMS: %s", err)
				}

				reenroll := func(clientCrt *x509.Certificate) *x509.Certificate {
					csr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: clientCrt.Subject.CommonName}, deviceKey)
					estCli := est.Client{
						Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
						AdditionalPathSegment: dms.ID,
						Certificates:          []*x509.Certificate{clientCrt},
						PrivateKey:            deviceKey,
						InsecureSkipVerify:    true,
					}
					crt, err := estCli.Reenroll(context.Background(), csr)
					if err != nil {
						t.Fatalf("unexpected error while reenrolling with certificate issued by '%s': %s", clientCrt.Issuer.CommonName, err)
					}
					return crt
				}

				// Old certificate (issued by the old CA, validated through ValidationCAs).
				if err := helpers.ValidateCertificate(oldEnrollCA, oldDeviceCrt, true); err != nil {
					t.Fatalf("device certificate should be issued by the old enrollment CA: %s", err)
				}
				newDeviceCrt := reenroll(oldDeviceCrt)
				checkReEnroll(t, newCACert, newDeviceCrt, deviceKey)

				// New certificate (issued by the new enrollment CA).
				renewedCrt := reenroll(newDeviceCrt)

				return newCACert, renewedCrt, deviceKey, nil
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err != nil {
					t.Fatalf("unexpected error: %s", err)
				}
				checkReEnroll(t, caCert, cert, key)
			},
		},
		{
			name: "Err/FakeCertificate",
			run: func() (caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				dms, _, deviceCrt, deviceKey := prepReenrollScenario(
					func(in *services.CreateDMSInput) {
						in.Settings.ReEnrollmentSettings.ReEnrollmentDelta = models.TimeDuration(time.Hour)
					},
					"1m",
				)

				fakeKey, _ := chelpers.GenerateRSAKey(2048)
				fakeCert, _ := chelpers.GenerateSelfSignedCertificate(fakeKey, deviceCrt.Subject.CommonName)

				newCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceCrt.Subject.CommonName}, deviceKey)

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{fakeCert},
					PrivateKey:            fakeKey,
					InsecureSkipVerify:    true,
				}

				_, err = estCli.Reenroll(context.Background(), newCsr)
				return nil, nil, nil, err
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err == nil {
					t.Fatalf("expected error. Got none")
				}

				expectedErr := "invalid certificate"
				if !strings.Contains(err.Error(), expectedErr) {
					t.Fatalf("error should contain '%s'. Got error %s", expectedErr, err.Error())
				}
			},
		},
		{
			name: "Err/WindowNotOpened",
			run: func() (caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				dms, _, deviceCrt, deviceKey := prepReenrollScenario(
					func(in *services.CreateDMSInput) {
						dur, _ := models.ParseDuration("3s")
						in.Settings.ReEnrollmentSettings.ReEnrollmentDelta = models.TimeDuration(dur)
					},
					"1m",
				)

				newCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceCrt.Subject.CommonName}, deviceKey)

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{deviceCrt},
					PrivateKey:            deviceKey,
					InsecureSkipVerify:    true,
				}

				_, err = estCli.Reenroll(context.Background(), newCsr)
				return nil, nil, nil, err
			},
			resultCheck: func(_, _ *x509.Certificate, _ any, err error) { assertEnrollmentDenied(t, err) },
		},
		{
			name: "OK/AllowExpired",
			run: func() (caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				dms, enrollmentCA, deviceCrt, deviceKey := prepReenrollScenario(
					func(in *services.CreateDMSInput) {
						in.Settings.ReEnrollmentSettings.ReEnrollmentDelta = models.TimeDuration(time.Hour)
						in.Settings.ReEnrollmentSettings.EnableExpiredRenewal = true
					},
					"2s",
				)

				newCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceCrt.Subject.CommonName}, deviceKey)

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{deviceCrt},
					PrivateKey:            deviceKey,
					InsecureSkipVerify:    true,
				}

				time.Sleep(time.Second * 4)

				reEnrollCRT, err := estCli.Reenroll(context.Background(), newCsr)
				if err != nil {
					t.Fatalf("unexpected error while enrolling: %s", err)
				}

				return enrollmentCA, reEnrollCRT, deviceKey, err
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err != nil {
					t.Fatalf("unexpected error: %s", err)
				}
				checkReEnroll(t, caCert, cert, key)
			},
		},
		{
			name: "Err/DenyExpired",
			run: func() (caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				dms, _, deviceCrt, deviceKey := prepReenrollScenario(
					func(in *services.CreateDMSInput) {
						in.Settings.ReEnrollmentSettings.ReEnrollmentDelta = models.TimeDuration(time.Hour)
						in.Settings.ReEnrollmentSettings.EnableExpiredRenewal = false
					},
					"2s",
				)

				newCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceCrt.Subject.CommonName}, deviceKey)

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{deviceCrt},
					PrivateKey:            deviceKey,
					InsecureSkipVerify:    true,
				}

				time.Sleep(time.Second * 4)

				_, err = estCli.Reenroll(context.Background(), newCsr)
				return nil, nil, nil, err
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err == nil {
					t.Fatalf("expected error. Got none")
				}

				expectedErr := "expired certificate"
				if !strings.Contains(err.Error(), expectedErr) {
					t.Fatalf("error should contain '%s'. Got error %s", expectedErr, err.Error())
				}
			},
		},
		{
			name: "Err/DenyRevoked",
			run: func() (caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				dms, _, deviceCrt, deviceKey := prepReenrollScenario(
					func(in *services.CreateDMSInput) {
						in.Settings.ReEnrollmentSettings.ReEnrollmentDelta = models.TimeDuration(time.Hour)
						in.Settings.ReEnrollmentSettings.EnableExpiredRenewal = false
					},
					"2s",
				)

				newCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceCrt.Subject.CommonName}, deviceKey)

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{deviceCrt},
					PrivateKey:            deviceKey,
					InsecureSkipVerify:    true,
				}

				_, err = testServers.CA.Service.UpdateCertificateStatus(context.Background(), services.UpdateCertificateStatusInput{
					SerialNumber:     helpers.SerialNumberToHexString(deviceCrt.SerialNumber),
					NewStatus:        models.StatusRevoked,
					RevocationReason: ocsp.Superseded,
				})
				if err != nil {
					t.Fatalf("could not revoke certificate: %s", err)
				}

				_, err = estCli.Reenroll(context.Background(), newCsr)
				return nil, nil, nil, err
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err == nil {
					t.Fatalf("expected error. Got none")
				}

				expectedErr := "certificate is revoked"
				if !strings.Contains(err.Error(), expectedErr) {
					t.Fatalf("error should contain '%s'. Got error %s", expectedErr, err.Error())
				}
			},
		},
		{
			// A slot that reads EXPIRED can still hold an active certificate. Decommissioning asks the CA, not the slot,
			// so it revokes that certificate: the device can no longer authenticate, and gets no new certificate.
			name: "Err/DecommissionedDeviceWithExpiredSlot",
			run: func() (caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				dms, _, deviceCrt, deviceKey := prepReenrollScenario(
					func(in *services.CreateDMSInput) {
						in.Settings.ReEnrollmentSettings.ReEnrollmentDelta = models.TimeDuration(time.Hour)
					},
					"1m",
				)

				deviceID := deviceCrt.Subject.CommonName
				device, err := testServers.DeviceManager.Service.GetDeviceByID(context.Background(), services.GetDeviceByIDInput{ID: deviceID})
				if err != nil {
					t.Fatalf("could not get device: %s", err)
				}

				// As the expiration monitoring would.
				slot := *device.IdentitySlot
				slot.Status = models.SlotExpired
				_, err = testServers.DeviceManager.Service.UpdateDeviceIdentitySlot(context.Background(), services.UpdateDeviceIdentitySlotInput{
					ID:   deviceID,
					Slot: slot,
				})
				if err != nil {
					t.Fatalf("could not expire the identity slot: %s", err)
				}

				_, err = testServers.DeviceManager.Service.UpdateDeviceStatus(context.Background(), services.UpdateDeviceStatusInput{
					ID:        deviceID,
					NewStatus: models.DeviceDecommissioned,
				})
				if err != nil {
					t.Fatalf("could not decommission device: %s", err)
				}

				revoked, err := testServers.CA.Service.GetCertificateBySerialNumber(context.Background(), services.GetCertificatesBySerialNumberInput{
					SerialNumber: helpers.SerialNumberToHexString(deviceCrt.SerialNumber),
				})
				if err != nil {
					t.Fatalf("could not get device certificate: %s", err)
				}
				if revoked.Status != models.StatusRevoked || revoked.RevocationReason != ocsp.CessationOfOperation {
					t.Fatalf("decommission must revoke the active certificate behind an EXPIRED slot. Got %s with reason %d", revoked.Status, revoked.RevocationReason)
				}

				newCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, deviceKey)
				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{deviceCrt},
					PrivateKey:            deviceKey,
					InsecureSkipVerify:    true,
				}

				enrollCAID := dms.Settings.EnrollmentSettings.EnrollmentCA
				issued := countIssuedCertificates(t, testServers, enrollCAID)
				_, err = estCli.Reenroll(context.Background(), newCsr)
				if after := countIssuedCertificates(t, testServers, enrollCAID); after != issued {
					t.Fatalf("no certificate must be issued to a decommissioned device: enrollment CA went from %d to %d certificates", issued, after)
				}

				return nil, nil, nil, err
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err == nil {
					t.Fatalf("expected error. Got none")
				}

				expectedErr := "certificate is revoked"
				if !strings.Contains(err.Error(), expectedErr) {
					t.Fatalf("error should contain '%s'. Got error %s", expectedErr, err.Error())
				}
			},
		},
		{
			name: "OK/RotateCAWithValidationCAs",
			run: func() (caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				dms, _, deviceCrt, deviceKey := prepReenrollScenario(
					func(in *services.CreateDMSInput) {
						in.Settings.ReEnrollmentSettings.ReEnrollmentDelta = models.TimeDuration(time.Hour)
						in.Settings.ReEnrollmentSettings.EnableExpiredRenewal = false
					},
					"5m",
				)

				newCA, err := createCA(fmt.Sprintf("rotated-ca-%s", uuid.NewV7().String()), "5y", "1y")
				if err != nil {
					t.Fatalf("could not create Rotational CA: %s", err)
				}

				dms.Settings.ReEnrollmentSettings.ReEnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = append(dms.Settings.ReEnrollmentSettings.ReEnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs, dms.Settings.EnrollmentSettings.EnrollmentCA)
				dms.Settings.EnrollmentSettings.EnrollmentCA = newCA.ID
				dms, err = dmsMgr.HttpDeviceManagerSDK.UpdateDMS(context.Background(), services.UpdateDMSInput{
					ID:       dms.ID,
					Name:     dms.Name,
					Metadata: dms.Metadata,
					Settings: &dms.Settings,
				})
				if err != nil {
					t.Fatalf("could not create update DMS: %s", err)
				}

				newCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceCrt.Subject.CommonName}, deviceKey)

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{deviceCrt},
					PrivateKey:            deviceKey,
					InsecureSkipVerify:    true,
				}

				reEnrollCRT, err := estCli.Reenroll(context.Background(), newCsr)
				if err != nil {
					t.Fatalf("unexpected error while enrolling: %s", err)
				}

				return (*x509.Certificate)(newCA.Certificate.Certificate), reEnrollCRT, deviceKey, err
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err != nil {
					t.Fatalf("unexpected error: %s", err)
				}
				checkReEnroll(t, caCert, cert, key)
			},
		},
		{
			name: "OK/RotateCAWithMultipleValidationCAs",
			run: func() (caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				dms, _, deviceCrt, deviceKey := prepReenrollScenario(
					func(in *services.CreateDMSInput) {
						in.Settings.ReEnrollmentSettings.ReEnrollmentDelta = models.TimeDuration(time.Hour)
						in.Settings.ReEnrollmentSettings.EnableExpiredRenewal = false
					},
					"5m",
				)

				newCA, err := createCA(fmt.Sprintf("rotated-ca-%s", uuid.NewV7().String()), "5y", "1y")
				if err != nil {
					t.Fatalf("could not create Rotational CA: %s", err)
				}

				unrelatedCA, err := createCA(fmt.Sprintf("unrelated-ca-%s", uuid.NewV7().String()), "5y", "1y")
				if err != nil {
					t.Fatalf("could not create unrelated CA: %s", err)
				}

				// The issuing CA is listed last, after a CA that does not exist and a CA that did not issue the certificate.
				dms.Settings.ReEnrollmentSettings.ReEnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = []string{
					fmt.Sprintf("non-existent-ca-%s", uuid.NewV7().String()),
					unrelatedCA.ID,
					dms.Settings.EnrollmentSettings.EnrollmentCA,
				}
				dms.Settings.EnrollmentSettings.EnrollmentCA = newCA.ID
				dms, err = dmsMgr.HttpDeviceManagerSDK.UpdateDMS(context.Background(), services.UpdateDMSInput{
					ID:       dms.ID,
					Name:     dms.Name,
					Metadata: dms.Metadata,
					Settings: &dms.Settings,
				})
				if err != nil {
					t.Fatalf("could not create update DMS: %s", err)
				}

				newCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceCrt.Subject.CommonName}, deviceKey)

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{deviceCrt},
					PrivateKey:            deviceKey,
					InsecureSkipVerify:    true,
				}

				reEnrollCRT, err := estCli.Reenroll(context.Background(), newCsr)
				if err != nil {
					t.Fatalf("unexpected error while enrolling: %s", err)
				}

				return (*x509.Certificate)(newCA.Certificate.Certificate), reEnrollCRT, deviceKey, err
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err != nil {
					t.Fatalf("unexpected error: %s", err)
				}
				checkReEnroll(t, caCert, cert, key)
			},
		},
		{
			name: "Err/RotateCAWithoutValidationCAs",
			run: func() (caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				dms, _, deviceCrt, deviceKey := prepReenrollScenario(
					func(in *services.CreateDMSInput) {
						in.Settings.ReEnrollmentSettings.ReEnrollmentDelta = models.TimeDuration(time.Hour)
						in.Settings.ReEnrollmentSettings.EnableExpiredRenewal = false
					},
					"5m",
				)

				newCA, err := createCA(fmt.Sprintf("rotated-ca-%s", uuid.NewV7().String()), "5y", "1y")
				if err != nil {
					t.Fatalf("could not create Rotational CA: %s", err)
				}

				// The enrollment CA is rotated but the old one is NOT added to the re-enrollment ValidationCAs.
				dms.Settings.EnrollmentSettings.EnrollmentCA = newCA.ID
				dms.Settings.ReEnrollmentSettings.ReEnrollmentOptionsESTRFC7030.AuthOptionsMTLS.ValidationCAs = []string{}
				dms, err = dmsMgr.HttpDeviceManagerSDK.UpdateDMS(context.Background(), services.UpdateDMSInput{
					ID:       dms.ID,
					Name:     dms.Name,
					Metadata: dms.Metadata,
					Settings: &dms.Settings,
				})
				if err != nil {
					t.Fatalf("could not update DMS: %s", err)
				}

				newCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceCrt.Subject.CommonName}, deviceKey)

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{deviceCrt},
					PrivateKey:            deviceKey,
					InsecureSkipVerify:    true,
				}

				_, err = estCli.Reenroll(context.Background(), newCsr)
				return nil, nil, nil, err
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err == nil {
					t.Fatalf("expected error. Got none")
				}

				expectedErr := "invalid certificate"
				if !strings.Contains(err.Error(), expectedErr) {
					t.Fatalf("error should contain '%s'. Got error %s", expectedErr, err.Error())
				}
			},
		},
		{
			name: "Err/SubjectModified",
			run: func() (caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				dms, _, deviceCrt, deviceKey := prepReenrollScenario(
					func(in *services.CreateDMSInput) {
						in.Settings.ReEnrollmentSettings.ReEnrollmentDelta = models.TimeDuration(time.Hour)
					},
					"1m",
				)

				newCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceCrt.Subject.CommonName, Organization: "MyOrg"}, deviceKey)

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{deviceCrt},
					PrivateKey:            deviceKey,
					InsecureSkipVerify:    true,
				}

				_, err = estCli.Reenroll(context.Background(), newCsr)
				return nil, nil, nil, err
			},
			resultCheck: func(_, _ *x509.Certificate, _ any, err error) { assertEnrollmentDenied(t, err) },
		},
		{
			name: "OK/PEMOutput",
			run: func() (caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				dms, enrollmentCA, deviceCrt, deviceKey := prepReenrollScenario(
					func(in *services.CreateDMSInput) {
						in.Settings.ReEnrollmentSettings.ReEnrollmentDelta = models.TimeDuration(time.Hour)
					},
					"1m",
				)

				newCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceCrt.Subject.CommonName}, deviceKey)

				estCli := pemESTClient{
					baseEndpoint: fmt.Sprintf("https://localhost:%d/.well-known/est/%s", dmsMgr.Port, dms.ID),
					cert:         deviceCrt,
					key:          deviceKey,
				}

				reEnrollCRT, err := estCli.ReEnroll(newCsr)
				if err != nil {
					t.Fatalf("unexpected error while enrolling: %s", err)
				}

				return enrollmentCA, reEnrollCRT, deviceKey, err
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err != nil {
					t.Fatalf("unexpected error: %s", err)
				}
				checkReEnroll(t, caCert, cert, key)
			},
		},
		{
			name: "OK/RevokeOnReEnroll",
			run: func() (caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				// First Create a DMS with RevokeOnReEnroll set to true. Old certificate should be revoked
				dms1, _, deviceCrt1, deviceKey1 := prepReenrollScenario(
					func(in *services.CreateDMSInput) {
						in.Settings.ReEnrollmentSettings.RevokeOnReEnrollment = true
					},
					"1m",
				)

				newCsr1, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceCrt1.Subject.CommonName}, deviceKey1)

				estCli := pemESTClient{
					baseEndpoint: fmt.Sprintf("https://localhost:%d/.well-known/est/%s", dmsMgr.Port, dms1.ID),
					cert:         deviceCrt1,
					key:          deviceKey1,
				}

				_, err = estCli.ReEnroll(newCsr1)
				if err != nil {
					t.Fatalf("unexpected error while enrolling: %s", err)
				}

				crt1, err := testServers.CA.Service.GetCertificateBySerialNumber(context.Background(), services.GetCertificatesBySerialNumberInput{
					SerialNumber: helpers.SerialNumberToHexString(deviceCrt1.SerialNumber),
				})
				if err != nil {
					t.Fatalf("could not get certificate: %s", err)
				}

				if crt1.Status != models.StatusRevoked {
					t.Fatalf("certificate should be revoked")
				}

				if crt1.RevocationReason != ocsp.Superseded {
					t.Fatalf("certificate should be revoked with reason superseded")
				}

				// Second Create a DMS with RevokeOnReEnroll set to false. Old certificate should not be revoked
				dms2, _, deviceCrt2, deviceKey2 := prepReenrollScenario(
					func(in *services.CreateDMSInput) {
						in.Settings.ReEnrollmentSettings.RevokeOnReEnrollment = false
					},
					"1m",
				)

				newCsr2, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceCrt2.Subject.CommonName}, deviceKey1)

				estCli = pemESTClient{
					baseEndpoint: fmt.Sprintf("https://localhost:%d/.well-known/est/%s", dmsMgr.Port, dms2.ID),
					cert:         deviceCrt2,
					key:          deviceKey2,
				}

				_, err = estCli.ReEnroll(newCsr2)
				if err != nil {
					t.Fatalf("unexpected error while enrolling: %s", err)
				}

				crt2, err := testServers.CA.Service.GetCertificateBySerialNumber(context.Background(), services.GetCertificatesBySerialNumberInput{
					SerialNumber: helpers.SerialNumberToHexString(deviceCrt2.SerialNumber),
				})
				if err != nil {
					t.Fatalf("could not get certificate: %s", err)
				}

				if crt2.Status != models.StatusActive {
					t.Fatalf("certificate should be active")
				}

				return nil, nil, nil, nil
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err != nil {
					t.Fatalf("unexpected error: %s", err)
				}
			},
		},
		{
			name: "OK/SkipInvalidCSRSignature",
			run: func() (caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				dms, enrollmentCA, deviceCrt, deviceKey := prepReenrollScenario(
					func(in *services.CreateDMSInput) {
						in.Settings.ReEnrollmentSettings.ReEnrollmentDelta = models.TimeDuration(time.Hour)
						in.Settings.EnrollmentSettings.VerifyCSRSignature = false
					},
					"1m",
				)

				newCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceCrt.Subject.CommonName}, deviceKey)
				badCSR, err := corruptCSR(newCsr)
				if err != nil {
					t.Fatalf("failed to parse corrupted CSR: %v", err)
				}

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{deviceCrt},
					PrivateKey:            deviceKey,
					InsecureSkipVerify:    true,
				}

				reEnrollCRT, err := estCli.Reenroll(context.Background(), badCSR)
				if err != nil {
					t.Fatalf("unexpected error while enrolling: %s", err)
				}

				return enrollmentCA, reEnrollCRT, deviceKey, err
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err != nil {
					t.Fatalf("unexpected error: %s", err)
				}
				checkReEnroll(t, caCert, cert, key)
			},
		},
		{
			name: "Err/InvalidCSRSignature",
			run: func() (caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				dms, _, deviceCrt, deviceKey := prepReenrollScenario(
					func(in *services.CreateDMSInput) {
						in.Settings.ReEnrollmentSettings.ReEnrollmentDelta = models.TimeDuration(time.Hour)
					},
					"1m",
				)

				newCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceCrt.Subject.CommonName}, deviceKey)
				badCSR, err := corruptCSR(newCsr)
				if err != nil {
					t.Fatalf("failed to parse corrupted CSR: %v", err)
				}

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{deviceCrt},
					PrivateKey:            deviceKey,
					InsecureSkipVerify:    true,
				}

				_, err = estCli.Reenroll(context.Background(), badCSR)
				return nil, nil, nil, err
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err == nil {
					t.Fatalf("expected error. Got none")
				}

				expectedErr := "invalid CSR signature"
				if !strings.Contains(err.Error(), expectedErr) {
					t.Fatalf("error should contain '%s'. Got error %s", expectedErr, err.Error())
				}
			},
		},
		{
			name: "OK/ExternalWebhook",
			run: func() (caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				dms, enrollmentCA, deviceCrt, deviceKey := prepReenrollScenario(
					func(in *services.CreateDMSInput) {
						in.Settings.ReEnrollmentSettings.ReEnrollmentDelta = models.TimeDuration(time.Hour)
					},
					"1m",
				)

				router, url, cleanup, err := tests.StartWebhookServer()
				if err != nil {
					t.Fatalf("could not start webhook server: %s", err)
				}
				defer cleanup()

				router.POST("/verify", func(c *gin.Context) {
					c.JSON(200, gin.H{"authorized": true})
				})

				dms.Settings.ReEnrollmentSettings.ReEnrollmentOptionsESTRFC7030.AuthMode = models.ESTAuthModeExternalWebhook
				dms.Settings.ReEnrollmentSettings.ReEnrollmentOptionsESTRFC7030.AuthOptionsExternalWebhook = models.WebhookCall{
					Name:   "myHook",
					Url:    url + "/verify",
					Config: insecureWebhookTestClient(),
				}
				dms, err = dmsMgr.HttpDeviceManagerSDK.UpdateDMS(context.Background(), services.UpdateDMSInput{
					ID:       dms.ID,
					Name:     dms.Name,
					Metadata: dms.Metadata,
					Settings: &dms.Settings,
				})
				if err != nil {
					t.Fatalf("could not update DMS to webhook auth mode: %s", err)
				}

				newCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceCrt.Subject.CommonName}, deviceKey)

				// No client cert needed for external-webhook-only reenrollment
				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{},
					PrivateKey:            nil,
					InsecureSkipVerify:    true,
				}

				reEnrollCRT, err := estCli.Reenroll(context.Background(), newCsr)
				if err != nil {
					t.Fatalf("unexpected error while reenrolling: %s", err)
				}

				return enrollmentCA, reEnrollCRT, deviceKey, nil
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err != nil {
					t.Fatalf("unexpected error: %s", err)
				}
				checkReEnroll(t, caCert, cert, key)
			},
		},
		{
			name: "Err/ExternalWebhook-WebhookDenied",
			run: func() (caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				dms, _, deviceCrt, deviceKey := prepReenrollScenario(
					func(in *services.CreateDMSInput) {
						in.Settings.ReEnrollmentSettings.ReEnrollmentDelta = models.TimeDuration(time.Hour)
					},
					"1m",
				)

				router, url, cleanup, err := tests.StartWebhookServer()
				if err != nil {
					t.Fatalf("could not start webhook server: %s", err)
				}
				defer cleanup()

				router.POST("/verify", func(c *gin.Context) {
					c.JSON(200, gin.H{"authorized": false})
				})

				dms.Settings.ReEnrollmentSettings.ReEnrollmentOptionsESTRFC7030.AuthMode = models.ESTAuthModeExternalWebhook
				dms.Settings.ReEnrollmentSettings.ReEnrollmentOptionsESTRFC7030.AuthOptionsExternalWebhook = models.WebhookCall{
					Name:   "myHook",
					Url:    url + "/verify",
					Config: insecureWebhookTestClient(),
				}
				dms, err = dmsMgr.HttpDeviceManagerSDK.UpdateDMS(context.Background(), services.UpdateDMSInput{
					ID:       dms.ID,
					Name:     dms.Name,
					Metadata: dms.Metadata,
					Settings: &dms.Settings,
				})
				if err != nil {
					t.Fatalf("could not update DMS to webhook auth mode: %s", err)
				}

				newCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceCrt.Subject.CommonName}, deviceKey)

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{},
					PrivateKey:            nil,
					InsecureSkipVerify:    true,
				}

				_, err = estCli.Reenroll(context.Background(), newCsr)
				return nil, nil, nil, err
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err == nil {
					t.Fatalf("expected error. Got none")
				}
				if !strings.Contains(err.Error(), "external webhook denied reenrollment") {
					t.Fatalf("error should contain 'external webhook denied reenrollment'. Got error %s", err.Error())
				}
			},
		},
		{
			name: "OK/CombinedMTLSAndWebhook",
			run: func() (caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				dms, enrollmentCA, deviceCrt, deviceKey := prepReenrollScenario(
					func(in *services.CreateDMSInput) {
						in.Settings.ReEnrollmentSettings.ReEnrollmentDelta = models.TimeDuration(time.Hour)
					},
					"1m",
				)

				router, url, cleanup, err := tests.StartWebhookServer()
				if err != nil {
					t.Fatalf("could not start webhook server: %s", err)
				}
				defer cleanup()

				router.POST("/verify", func(c *gin.Context) {
					c.JSON(200, gin.H{"authorized": true})
				})

				dms.Settings.ReEnrollmentSettings.ReEnrollmentOptionsESTRFC7030.AuthMode = models.ESTAuthModeClientCertificateAndWebhook
				dms.Settings.ReEnrollmentSettings.ReEnrollmentOptionsESTRFC7030.AuthOptionsExternalWebhook = models.WebhookCall{
					Name:   "myHook",
					Url:    url + "/verify",
					Config: insecureWebhookTestClient(),
				}
				dms, err = dmsMgr.HttpDeviceManagerSDK.UpdateDMS(context.Background(), services.UpdateDMSInput{
					ID:       dms.ID,
					Name:     dms.Name,
					Metadata: dms.Metadata,
					Settings: &dms.Settings,
				})
				if err != nil {
					t.Fatalf("could not update DMS to combined auth mode: %s", err)
				}

				newCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceCrt.Subject.CommonName}, deviceKey)

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{deviceCrt},
					PrivateKey:            deviceKey,
					InsecureSkipVerify:    true,
				}

				reEnrollCRT, err := estCli.Reenroll(context.Background(), newCsr)
				if err != nil {
					t.Fatalf("unexpected error while reenrolling: %s", err)
				}

				return enrollmentCA, reEnrollCRT, deviceKey, nil
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err != nil {
					t.Fatalf("unexpected error: %s", err)
				}
				checkReEnroll(t, caCert, cert, key)
			},
		},
		{
			name: "Err/CombinedMTLSAndWebhook-WebhookDenied",
			run: func() (caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				dms, _, deviceCrt, deviceKey := prepReenrollScenario(
					func(in *services.CreateDMSInput) {
						in.Settings.ReEnrollmentSettings.ReEnrollmentDelta = models.TimeDuration(time.Hour)
					},
					"1m",
				)

				router, url, cleanup, err := tests.StartWebhookServer()
				if err != nil {
					t.Fatalf("could not start webhook server: %s", err)
				}
				defer cleanup()

				router.POST("/verify", func(c *gin.Context) {
					c.JSON(200, gin.H{"authorized": false})
				})

				dms.Settings.ReEnrollmentSettings.ReEnrollmentOptionsESTRFC7030.AuthMode = models.ESTAuthModeClientCertificateAndWebhook
				dms.Settings.ReEnrollmentSettings.ReEnrollmentOptionsESTRFC7030.AuthOptionsExternalWebhook = models.WebhookCall{
					Name:   "myHook",
					Url:    url + "/verify",
					Config: insecureWebhookTestClient(),
				}
				dms, err = dmsMgr.HttpDeviceManagerSDK.UpdateDMS(context.Background(), services.UpdateDMSInput{
					ID:       dms.ID,
					Name:     dms.Name,
					Metadata: dms.Metadata,
					Settings: &dms.Settings,
				})
				if err != nil {
					t.Fatalf("could not update DMS to combined auth mode: %s", err)
				}

				newCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceCrt.Subject.CommonName}, deviceKey)

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{deviceCrt},
					PrivateKey:            deviceKey,
					InsecureSkipVerify:    true,
				}

				_, err = estCli.Reenroll(context.Background(), newCsr)
				return nil, nil, nil, err
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err == nil {
					t.Fatalf("expected error. Got none")
				}
				if !strings.Contains(err.Error(), "external webhook denied reenrollment") {
					t.Fatalf("error should contain 'external webhook denied reenrollment'. Got error %s", err.Error())
				}
			},
		},
		{
			name: "Err/CombinedMTLSAndWebhook-InvalidCert",
			run: func() (caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				dms, _, deviceCrt, deviceKey := prepReenrollScenario(
					func(in *services.CreateDMSInput) {
						in.Settings.ReEnrollmentSettings.ReEnrollmentDelta = models.TimeDuration(time.Hour)
					},
					"1m",
				)

				router, url, cleanup, err := tests.StartWebhookServer()
				if err != nil {
					t.Fatalf("could not start webhook server: %s", err)
				}
				defer cleanup()

				// webhook should never be reached since mTLS fails first
				var webhookCallCount atomic.Int32
				router.POST("/verify", func(c *gin.Context) {
					webhookCallCount.Add(1)
					c.JSON(200, gin.H{"authorized": true})
				})

				dms.Settings.ReEnrollmentSettings.ReEnrollmentOptionsESTRFC7030.AuthMode = models.ESTAuthModeClientCertificateAndWebhook
				dms.Settings.ReEnrollmentSettings.ReEnrollmentOptionsESTRFC7030.AuthOptionsExternalWebhook = models.WebhookCall{
					Name:   "myHook",
					Url:    url + "/verify",
					Config: insecureWebhookTestClient(),
				}
				dms, err = dmsMgr.HttpDeviceManagerSDK.UpdateDMS(context.Background(), services.UpdateDMSInput{
					ID:       dms.ID,
					Name:     dms.Name,
					Metadata: dms.Metadata,
					Settings: &dms.Settings,
				})
				if err != nil {
					t.Fatalf("could not update DMS to combined auth mode: %s", err)
				}

				// present a self-signed cert (not from the enroll CA)
				fakeKey, _ := chelpers.GenerateRSAKey(2048)
				fakeCert, _ := chelpers.GenerateSelfSignedCertificate(fakeKey, deviceCrt.Subject.CommonName)

				newCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceCrt.Subject.CommonName}, deviceKey)

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{fakeCert},
					PrivateKey:            fakeKey,
					InsecureSkipVerify:    true,
				}

				_, err = estCli.Reenroll(context.Background(), newCsr)
				if webhookCallCount.Load() != 0 {
					t.Fatalf("webhook must not be called when client certificate validation fails first, but was called %d time(s)", webhookCallCount.Load())
				}
				return nil, nil, nil, err
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err == nil {
					t.Fatalf("expected error. Got none")
				}
			},
		},
		{
			name: "Err/CombinedMTLSAndWebhook-NoCert",
			run: func() (caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				dms, _, deviceCrt, deviceKey := prepReenrollScenario(
					func(in *services.CreateDMSInput) {
						in.Settings.ReEnrollmentSettings.ReEnrollmentDelta = models.TimeDuration(time.Hour)
					},
					"1m",
				)

				router, url, cleanup, err := tests.StartWebhookServer()
				if err != nil {
					t.Fatalf("could not start webhook server: %s", err)
				}
				defer cleanup()

				var webhookCallCount atomic.Int32
				router.POST("/verify", func(c *gin.Context) {
					webhookCallCount.Add(1)
					c.JSON(200, gin.H{"authorized": true})
				})

				dms.Settings.ReEnrollmentSettings.ReEnrollmentOptionsESTRFC7030.AuthMode = models.ESTAuthModeClientCertificateAndWebhook
				dms.Settings.ReEnrollmentSettings.ReEnrollmentOptionsESTRFC7030.AuthOptionsExternalWebhook = models.WebhookCall{
					Name:   "myHook",
					Url:    url + "/verify",
					Config: insecureWebhookTestClient(),
				}
				dms, err = dmsMgr.HttpDeviceManagerSDK.UpdateDMS(context.Background(), services.UpdateDMSInput{
					ID:       dms.ID,
					Name:     dms.Name,
					Metadata: dms.Metadata,
					Settings: &dms.Settings,
				})
				if err != nil {
					t.Fatalf("could not update DMS to combined auth mode: %s", err)
				}

				newCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceCrt.Subject.CommonName}, deviceKey)

				// No client cert presented - should be rejected at the mTLS step
				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{},
					PrivateKey:            nil,
					InsecureSkipVerify:    true,
				}

				_, err = estCli.Reenroll(context.Background(), newCsr)
				if webhookCallCount.Load() != 0 {
					t.Fatalf("webhook must not be called when client certificate validation fails first, but was called %d time(s)", webhookCallCount.Load())
				}
				return nil, nil, nil, err
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err == nil {
					t.Fatalf("expected error. Got none")
				}
			},
		},
		{
			name: "OK/ReEnrollNoAuthIndependent",
			run: func() (caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				dms, enrollmentCA, deviceCrt, deviceKey := prepReenrollScenario(
					func(in *services.CreateDMSInput) {
						in.Settings.ReEnrollmentSettings.ReEnrollmentDelta = models.TimeDuration(time.Hour)
						in.Settings.ReEnrollmentSettings.ReEnrollmentOptionsESTRFC7030.AuthMode = models.ESTAuthModeNoAuth
					},
					"1m",
				)

				newCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceCrt.Subject.CommonName}, deviceKey)

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{},
					PrivateKey:            nil,
					InsecureSkipVerify:    true,
				}

				reEnrollCRT, err := estCli.Reenroll(context.Background(), newCsr)
				if err != nil {
					t.Fatalf("unexpected error while reenrolling: %s", err)
				}

				return enrollmentCA, reEnrollCRT, deviceKey, nil
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err != nil {
					t.Fatalf("unexpected error: %s", err)
				}
				checkReEnroll(t, caCert, cert, key)
			},
		},
		{
			name: "Err/ReenrollAuthMissing",
			run: func() (caCert *x509.Certificate, cert *x509.Certificate, key any, err error) {
				dms, _, deviceCrt, deviceKey := prepReenrollScenario(
					func(in *services.CreateDMSInput) {
						in.Settings.ReEnrollmentSettings.ReEnrollmentDelta = models.TimeDuration(time.Hour)
					},
					"1m",
				)

				dms.Settings.ReEnrollmentSettings.ReEnrollmentOptionsESTRFC7030 = models.EnrollmentOptionsESTRFC7030{}
				dms, err = dmsMgr.HttpDeviceManagerSDK.UpdateDMS(context.Background(), services.UpdateDMSInput{
					ID:       dms.ID,
					Name:     dms.Name,
					Metadata: dms.Metadata,
					Settings: &dms.Settings,
				})
				if err != nil {
					t.Fatalf("could not clear reenroll auth settings: %s", err)
				}

				newCsr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceCrt.Subject.CommonName}, deviceKey)

				estCli := est.Client{
					Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
					AdditionalPathSegment: dms.ID,
					Certificates:          []*x509.Certificate{deviceCrt},
					PrivateKey:            deviceKey,
					InsecureSkipVerify:    true,
				}

				_, err = estCli.Reenroll(context.Background(), newCsr)
				return nil, nil, nil, err
			},
			resultCheck: func(caCert, cert *x509.Certificate, key any, err error) {
				if err == nil {
					t.Fatalf("expected error. Got none")
				}
				if !strings.Contains(err.Error(), errs.ErrDMSAuthModeNotSupported.Error()) {
					t.Fatalf("error should contain '%s'. Got error %s", errs.ErrDMSAuthModeNotSupported.Error(), err.Error())
				}
			},
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			tc.resultCheck(tc.run())
		})
	}
}

func TestGetAllDMS(t *testing.T) {
	// t.Parallel()
	devsIds := [3]string{"test1", "test2", "test3"}
	devsIds2 := [3]string{"test11", "test12", "test13"}
	dmsMgr, _, err := StartDMSManagerServiceTestServer(t)
	if err != nil {
		t.Fatalf("could not create DMS Manager test server: %s", err)
	}
	createDMS := func(modifier func(in *services.CreateDMSInput)) (*models.DMS, error) {
		input := services.CreateDMSInput{
			ID:       uuid.NewV7().String(),
			Name:     "MyIotFleet",
			Metadata: map[string]any{},
			Settings: models.DMSSettings{
				EnrollmentSettings: models.EnrollmentSettings{
					EnrollmentProtocol: models.EST,
					EnrollmentOptionsESTRFC7030: models.EnrollmentOptionsESTRFC7030{
						AuthMode: models.ESTAuthModeClientCertificate,
						AuthOptionsMTLS: models.AuthOptionsClientCertificate{
							ChainLevelValidation: -1,
							ValidationCAs:        []string{},
						},
					},
					DeviceProvisionProfile: models.DeviceProvisionProfile{
						Icon:      "BiSolidCreditCardFront",
						IconColor: "#25ee32-#222222",
						Metadata:  map[string]any{},
						Tags:      []string{"iot", "testdms", "cloud"},
					},
					RegistrationMode:            models.JITP,
					EnableReplaceableEnrollment: true,
					VerifyCSRSignature:          true,
				},
				ReEnrollmentSettings: models.ReEnrollmentSettings{
					ReEnrollmentDelta:           models.TimeDuration(time.Hour),
					EnableExpiredRenewal:        true,
					PreventiveReEnrollmentDelta: models.TimeDuration(time.Minute * 3),
					CriticalReEnrollmentDelta:   models.TimeDuration(time.Minute * 2),
				},
				CADistributionSettings: models.CADistributionSettings{
					IncludeLamassuSystemCA: true,
					IncludeEnrollmentCA:    true,
					ManagedCAs:             []string{},
				},
			},
		}

		modifier(&input)

		return dmsMgr.Service.CreateDMS(context.Background(), input)
	}

	var testcases = []struct {
		name        string
		run         func() ([]models.DMS, error)
		resultCheck func(dmss []models.DMS, err error)
	}{
		{
			name: "OK/ExhaustiveRunTrue",
			run: func() ([]models.DMS, error) {
				dmss := []models.DMS{}
				_, err = createDMS(func(in *services.CreateDMSInput) {
					in.ID = devsIds[0]
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				_, err = createDMS(func(in *services.CreateDMSInput) {
					in.ID = devsIds[1]
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}
				_, err = createDMS(func(in *services.CreateDMSInput) {
					in.ID = devsIds[2]
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}
				request := services.GetAllInput{
					ListInput: resources.ListInput[models.DMS]{
						QueryParameters: &resources.QueryParameters{
							PageSize: 2,
							Sort: resources.SortOptions{
								SortMode:  resources.SortModeAsc,
								SortField: "id",
							},
						},
						ExhaustiveRun: true,
						ApplyFunc: func(dms models.DMS) {
							dmss = append(dmss, dms)
						},
					},
				}

				bookmark, err := dmsMgr.HttpDeviceManagerSDK.GetAll(context.Background(), request)

				fmt.Println(bookmark)

				return dmss, err
			},
			resultCheck: func(dmss []models.DMS, err error) {
				if err != nil {
					t.Fatalf("unexpected error: %s", err)
				}
				if len(dmss) != 3 {
					t.Fatalf("the amount of the DMS should be 3, insted got it: %d", len(dmss))
				}
			},
		},
		{
			name: "Err/ExhaustiveRunFalse",
			run: func() ([]models.DMS, error) {
				dmss := []models.DMS{}
				_, err = createDMS(func(in *services.CreateDMSInput) {
					in.ID = devsIds2[0]
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}

				_, err = createDMS(func(in *services.CreateDMSInput) {
					in.ID = devsIds2[1]
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}
				_, err = createDMS(func(in *services.CreateDMSInput) {
					in.ID = devsIds2[2]
				})
				if err != nil {
					t.Fatalf("could not create DMS: %s", err)
				}
				request := services.GetAllInput{
					ListInput: resources.ListInput[models.DMS]{
						QueryParameters: &resources.QueryParameters{
							PageSize: 2,
							Sort: resources.SortOptions{
								SortMode:  resources.SortModeAsc,
								SortField: "id",
							},
						},
						ExhaustiveRun: false,
						ApplyFunc: func(dms models.DMS) {
							dmss = append(dmss, dms)
						},
					},
				}

				bookmark, err := dmsMgr.HttpDeviceManagerSDK.GetAll(context.Background(), request)

				fmt.Println(bookmark)

				return dmss, err
			},
			resultCheck: func(dmss []models.DMS, err error) {
				if err != nil {
					t.Fatalf("unexpected error: %s", err)
				}
				if len(dmss) != 2 {
					t.Fatalf("the amount of the DMS should be 2, insted got it: %d", len(dmss))
				}
			},
		},
	}

	for _, tc := range testcases {

		t.Run(tc.name, func(t *testing.T) {
			tc.resultCheck(tc.run())
		})
	}
}

func checkDMS(t *testing.T, dms *models.DMS, dmsSample services.CreateDMSInput) {
	if dms.ID != dmsSample.ID {
		t.Fatalf("device id mismatch: expected %s, got %s", dmsSample.ID, dms.ID)
	}
}

type pemESTClient struct {
	cert         *x509.Certificate
	key          any
	baseEndpoint string
}

func (c *pemESTClient) Enroll(r *x509.CertificateRequest) (*x509.Certificate, error) {
	return c.commonEnrollPEM(r, false)
}
func (c *pemESTClient) ReEnroll(r *x509.CertificateRequest) (*x509.Certificate, error) {
	return c.commonEnrollPEM(r, true)
}

func (c *pemESTClient) commonEnrollPEM(r *x509.CertificateRequest, renew bool) (*x509.Certificate, error) {
	keyPem, err := chelpers.PrivateKeyToPEM(c.key)
	if err != nil {
		return nil, err
	}

	cer, err := tls.X509KeyPair([]byte(chelpers.CertificateToPEM(c.cert)), []byte(keyPem))
	if err != nil {
		return nil, err
	}

	client := http.Client{}
	client.Transport = &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			Certificates:       []tls.Certificate{cer},
		},
	}

	reqBody := io.NopCloser(bytes.NewBuffer([]byte(base64.StdEncoding.EncodeToString(r.Raw))))

	var endpoint = "/simpleenroll"
	if renew {
		endpoint = "/simplereenroll"
	}

	uriEndpoint := fmt.Sprintf("%s%s", c.baseEndpoint, endpoint)

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, uriEndpoint, reqBody)
	if err != nil {
		return nil, fmt.Errorf("failed to make new HTTP request: %w", err)
	}

	req.Header.Set("User-Agent", "pem-test")
	req.Header.Set("Accept", "application/x-pem-file")
	req.Header.Set("Content-Type", "application/pkcs10")
	req.Header.Set("Content-Transfer-Encoding", "base64")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to execute HTTP request: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("non 200 status code: %s", resp.Status)
	}

	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	cert, err := chelpers.ParseCertificate(string(b))
	if err != nil {
		return nil, err
	}

	return cert, nil
}

func corruptCSR(csr *x509.CertificateRequest) (*x509.CertificateRequest, error) {

	rawCSR := csr.Raw

	// Corrupt the signature (flip some bits)
	corruptDER := make([]byte, len(rawCSR))
	copy(corruptDER, rawCSR)

	// Flip a byte in the signature
	corruptDER[len(corruptDER)-1] ^= 0xFF

	// Parse the corrupted CSR
	badCSR, err := x509.ParseCertificateRequest(corruptDER)
	if err != nil {
		return nil, err
	}

	return badCSR, nil
}

// insecureWebhookTestClient skips server certificate validation: the test
// webhook servers use self-signed certificates.
func insecureWebhookTestClient() models.WebhookCallHttpClient {
	var c models.WebhookCallHttpClient
	c.AuthMode = config.NoAuth
	c.InsecureSkipVerify = true
	return c
}

// TestESTEnrollRegisteredDeviceWithoutIdentity covers enrollment of a device
// that exists before it enrolls (pre-registered, or created by hand in a JITP
// DMS). A DMS that forbids replaceable enrollment still issues the first
// certificate and refuses a second one, and a decommissioned device must never
// get a certificate.
func TestESTEnrollRegisteredDeviceWithoutIdentity(t *testing.T) {
	ctx := context.Background()

	dmsMgr, testServers, err := StartDMSManagerServiceTestServer(t)
	require.NoError(t, err, "could not create DMS Manager test server")

	createCA := func(t *testing.T, name string) *models.CACertificate {
		dur, _ := models.ParseDuration("1y")
		profile, err := testServers.CA.Service.CreateIssuanceProfile(ctx, services.CreateIssuanceProfileInput{
			Profile: models.IssuanceProfile{
				Validity: models.Validity{Type: models.Duration, Duration: models.TimeDuration(time.Hour)},
			},
		})
		require.NoError(t, err, "could not create issuance profile")

		ca, err := testServers.CA.Service.CreateCA(ctx, services.CreateCAInput{
			KeyMetadata:  models.KeyMetadata{Type: models.KeyType(x509.ECDSA), Bits: 256},
			Subject:      models.Subject{CommonName: name},
			CAExpiration: models.Validity{Type: models.Duration, Duration: models.TimeDuration(dur)},
			ProfileID:    profile.ID,
			Metadata:     map[string]any{},
		})
		require.NoError(t, err, "could not create CA %s", name)
		return ca
	}

	type fixture struct {
		dms      *models.DMS
		enrollCA *models.CACertificate
		estCli   est.Client
	}

	setup := func(t *testing.T, mode models.RegistrationMode, replaceable bool) fixture {
		bootstrapCA := createCA(t, "boot")
		enrollCA := createCA(t, "enroll")

		dms, err := dmsMgr.Service.CreateDMS(ctx, services.CreateDMSInput{
			ID:       uuid.NewV7().String(),
			Name:     "first-identity",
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
						Metadata: map[string]any{},
						Tags:     []string{},
					},
					RegistrationMode:            mode,
					EnableReplaceableEnrollment: replaceable,
					VerifyCSRSignature:          true,
				},
				ReEnrollmentSettings: models.ReEnrollmentSettings{
					ReEnrollmentDelta:           models.TimeDuration(time.Hour),
					PreventiveReEnrollmentDelta: models.TimeDuration(time.Minute * 3),
					CriticalReEnrollmentDelta:   models.TimeDuration(time.Minute * 2),
				},
				CADistributionSettings: models.CADistributionSettings{ManagedCAs: []string{}},
			},
		})
		require.NoError(t, err, "could not create DMS")

		bootKey, _ := chelpers.GenerateECDSAKey(elliptic.P256())
		bootCSR, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: "boot-cert"}, bootKey)
		bootCrt, err := testServers.CA.Service.SignCertificate(ctx, services.SignCertificateInput{
			CAID:              bootstrapCA.ID,
			CertRequest:       (*models.X509CertificateRequest)(bootCSR),
			IssuanceProfileID: bootstrapCA.ProfileID,
		})
		require.NoError(t, err, "could not sign bootstrap certificate")

		return fixture{
			dms:      dms,
			enrollCA: enrollCA,
			estCli: est.Client{
				Host:                  fmt.Sprintf("localhost:%d", dmsMgr.Port),
				AdditionalPathSegment: dms.ID,
				Certificates:          []*x509.Certificate{(*x509.Certificate)(bootCrt.Certificate)},
				PrivateKey:            bootKey,
				InsecureSkipVerify:    true,
			},
		}
	}

	registerDevice := func(t *testing.T, dmsID string) string {
		deviceID := fmt.Sprintf("registered-device-%s", uuid.NewV7().String())
		_, err := testServers.DeviceManager.Service.CreateDevice(ctx, services.CreateDeviceInput{
			ID:        deviceID,
			Alias:     deviceID,
			Tags:      []string{},
			Metadata:  map[string]any{},
			DMSID:     dmsID,
			Icon:      "test",
			IconColor: "#000000",
		})
		require.NoError(t, err, "could not register device")
		return deviceID
	}

	newCSR := func(deviceID string) *x509.CertificateRequest {
		key, _ := chelpers.GenerateECDSAKey(elliptic.P256())
		csr, _ := chelpers.GenerateCertificateRequest(models.Subject{CommonName: deviceID}, key)
		return csr
	}

	issuedSerials := func(t *testing.T, f fixture, deviceID string) []string {
		serials := []string{}
		_, err := testServers.CA.Service.GetCertificatesByCA(ctx, services.GetCertificatesByCAInput{
			CAID: f.enrollCA.ID,
			ListInput: resources.ListInput[models.Certificate]{
				ExhaustiveRun: true,
				ApplyFunc: func(c models.Certificate) {
					if c.Subject.CommonName == deviceID {
						serials = append(serials, c.SerialNumber)
					}
				},
			},
		})
		require.NoError(t, err)
		return serials
	}

	assertFirstEnrollment := func(t *testing.T, f fixture, deviceID string) string {
		crt, err := f.estCli.Enroll(ctx, newCSR(deviceID))
		require.NoError(t, err, "first enrollment of a device without identity must succeed")
		assert.Equal(t, deviceID, crt.Subject.CommonName)
		assert.NoError(t, crt.CheckSignatureFrom((*x509.Certificate)(f.enrollCA.Certificate.Certificate)))

		device, err := testServers.DeviceManager.Service.GetDeviceByID(ctx, services.GetDeviceByIDInput{ID: deviceID})
		require.NoError(t, err)
		require.NotNil(t, device.IdentitySlot, "the issued certificate must be bound to the device")
		serial := helpers.SerialNumberToHexString(crt.SerialNumber)
		assert.Equal(t, serial, device.IdentitySlot.Secrets[device.IdentitySlot.ActiveVersion])
		return serial
	}

	// The replaceable switch only governs replacing an identity: a registered device without one always gets its first.
	for _, mode := range []models.RegistrationMode{models.PreRegistration, models.JITP} {
		for _, replaceable := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/Replaceable=%t/FirstEnrollmentSucceeds", mode, replaceable), func(t *testing.T) {
				f := setup(t, mode, replaceable)
				assertFirstEnrollment(t, f, registerDevice(t, f.dms.ID))
			})
		}
	}

	t.Run("PRE_REGISTRATION/NotReplaceable/SecondEnrollmentIsForbidden", func(t *testing.T) {
		f := setup(t, models.PreRegistration, false)
		deviceID := registerDevice(t, f.dms.ID)
		firstSerial := assertFirstEnrollment(t, f, deviceID)

		_, err := f.estCli.Enroll(ctx, newCSR(deviceID))
		require.Error(t, err)
		assert.Contains(t, err.Error(), errs.ErrDMSEnrollmentDenied.Error())
		assert.Equal(t, []string{firstSerial}, issuedSerials(t, f, deviceID), "a forbidden enrollment must not issue a certificate")
	})

	for _, replaceable := range []bool{false, true} {
		t.Run(fmt.Sprintf("PRE_REGISTRATION/Replaceable=%t/DecommissionedDeviceIsRejected", replaceable), func(t *testing.T) {
			f := setup(t, models.PreRegistration, replaceable)
			deviceID := registerDevice(t, f.dms.ID)
			_, err := testServers.DeviceManager.Service.UpdateDeviceStatus(ctx, services.UpdateDeviceStatusInput{
				ID:        deviceID,
				NewStatus: models.DeviceDecommissioned,
			})
			require.NoError(t, err, "could not decommission device")

			_, err = f.estCli.Enroll(ctx, newCSR(deviceID))
			require.Error(t, err)
			assert.Contains(t, err.Error(), errs.ErrDMSEnrollmentDenied.Error())
			assert.Empty(t, issuedSerials(t, f, deviceID), "no certificate may be issued for a decommissioned device")
		})
	}
}
