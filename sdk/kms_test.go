package sdk

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/require"
)

// The KMS answers the C2 errors with these statuses (backend/pkg/controllers/kms.go); the SDK gives the caller the
// same errors the service returns, details kept.
func TestKMSSDKMapsC2Errors(t *testing.T) {
	patch := []models.PatchOperation{{Op: models.PatchAdd, Path: "/-", Value: "a"}}
	for name, tc := range map[string]struct {
		status int
		err    error // what the KMS answers; it wraps want or is want
		want   error
		call   func(services.KMSService) error
	}{
		"create with a taken name": {http.StatusConflict, fmt.Errorf("%w: payments", errs.ErrKeyNameExists), errs.ErrKeyNameExists, func(c services.KMSService) error {
			_, err := c.CreateKey(context.Background(), services.CreateKeyInput{Algorithm: "ECDSA", Size: 256, Name: "payments"})
			return err
		}},
		"rename to a taken name": {http.StatusConflict, errs.ErrKeyNameExists, errs.ErrKeyNameExists, func(c services.KMSService) error {
			_, err := c.UpdateKeyName(context.Background(), services.UpdateKeyNameInput{ID: "k", Name: "payments"})
			return err
		}},
		"an alias another key has": {http.StatusConflict, errs.ErrKeyAliasExists, errs.ErrKeyAliasExists, func(c services.KMSService) error {
			_, err := c.UpdateKeyAliases(context.Background(), services.UpdateKeyAliasesInput{ID: "k", Patches: patch})
			return err
		}},
		"an alias on several keys": {http.StatusBadRequest, errs.ErrKeyAliasAmbiguous, errs.ErrKeyAliasAmbiguous, func(c services.KMSService) error {
			_, err := c.GetKey(context.Background(), services.GetKeyInput{Identifier: "twice"})
			return err
		}},
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_ = json.NewEncoder(w).Encode(map[string]string{"err": tc.err.Error()})
			}))
			defer server.Close()
			err := tc.call(NewHttpKMSClient(server.Client(), server.URL))
			require.ErrorIs(t, err, tc.want)
			require.Equal(t, tc.err.Error(), err.Error())
		})
	}
}

// The lifecycle endpoints of C3: the SDK calls the right path with the right body and maps the 409 errors.
func TestKMSSDKLifecycle(t *testing.T) {
	for name, tc := range map[string]struct {
		path, body string
		call       func(services.KMSService) error
	}{
		"activate": {"POST /v1/keys/k/activate", "", func(c services.KMSService) error {
			_, err := c.ActivateKey(context.Background(), services.KeyActionInput{Identifier: "k"})
			return err
		}},
		"deactivate": {"POST /v1/keys/k/deactivate", `{"reason":"Superseded","message":"m"}`, func(c services.KMSService) error {
			_, err := c.RevokeKey(context.Background(), services.RevokeKeyInput{KeyActionInput: services.KeyActionInput{Identifier: "k"},
				Reason: kmip.RevocationSuperseded, Message: "m"})
			return err
		}},
		"revoke": {"POST /v1/keys/k/revoke", `{"reason":"KeyCompromise","compromise_occurrence_date":"2026-06-01T00:00:00Z"}`, func(c services.KMSService) error {
			when := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
			_, err := c.RevokeKey(context.Background(), services.RevokeKeyInput{KeyActionInput: services.KeyActionInput{Identifier: "k"},
				Reason: kmip.RevocationKeyCompromise, CompromiseOccurrenceDate: &when})
			return err
		}},
		"destroy": {"POST /v1/keys/k/destroy", "", func(c services.KMSService) error {
			_, err := c.DestroyKey(context.Background(), services.KeyActionInput{Identifier: "k"})
			return err
		}},
		"restrict": {"POST /v1/keys/k/restrict", `{"keep":["CRLSign"]}`, func(c services.KMSService) error {
			_, err := c.RestrictKey(context.Background(), services.RestrictKeyInput{KeyActionInput: services.KeyActionInput{Identifier: "k"},
				Keep: kmip.UsageCRLSign})
			return err
		}},
		"attributes": {"GET /v1/keys/k/attributes?name=State&name=Name", "", func(c services.KMSService) error {
			_, err := c.GetKeyAttributes(context.Background(), services.GetKeyAttributesInput{KeyActionInput: services.KeyActionInput{Identifier: "k"},
				Names: []string{"State", "Name"}})
			return err
		}},
		"sign for a CRL": {"POST /v1/keys/k/sign", `{"algorithm":"ECDSA_SHA_256","message":"bQ==","message_type":"raw","usage":"CRLSign"}`, func(c services.KMSService) error {
			_, err := c.SignMessage(context.Background(), services.SignMessageInput{Identifier: "k", Algorithm: "ECDSA_SHA_256",
				Message: []byte("m"), MessageType: models.Raw, Usage: kmip.UsageCRLSign})
			return err
		}},
	} {
		t.Run(name, func(t *testing.T) {
			var got, body string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = r.Method + " " + r.URL.RequestURI()
				b, _ := io.ReadAll(r.Body)
				body = string(b)
				_, _ = w.Write([]byte(`{}`))
			}))
			defer server.Close()
			require.NoError(t, tc.call(NewHttpKMSClient(server.Client(), server.URL)))
			require.Equal(t, tc.path, got)
			if tc.body != "" {
				require.JSONEq(t, tc.body, body)
			}
		})
	}
}

func TestKMSSDKLifecycleErrors(t *testing.T) {
	for _, want := range []error{errs.ErrKeyWrongState, errs.ErrKeyInUse, errs.ErrKeyDestroyed, errs.ErrKeyStateChanged} {
		t.Run(want.Error(), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string]string{"err": fmt.Errorf("%w: detail", want).Error()})
			}))
			defer server.Close()
			_, err := NewHttpKMSClient(server.Client(), server.URL).DestroyKey(context.Background(), services.KeyActionInput{Identifier: "k"})
			require.ErrorIs(t, err, want)
		})
	}
}

// Verify answers 409 when the key's state or usage does not allow it (a compromised key, C3).
func TestKMSSDKVerifyLifecycleErrors(t *testing.T) {
	for _, want := range []error{errs.ErrKeyWrongState, errs.ErrKeyDestroyed, errs.ErrKeyUsageNotAllowed} {
		t.Run(want.Error(), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string]string{"err": fmt.Errorf("%w: detail", want).Error()})
			}))
			defer server.Close()
			_, err := NewHttpKMSClient(server.Client(), server.URL).VerifySignature(context.Background(), services.VerifySignInput{
				Identifier: "k", Algorithm: "ECDSA_SHA_256", Message: []byte("m"), Signature: []byte("s"), MessageType: models.Raw})
			require.ErrorIs(t, err, want)
		})
	}
}

func TestKMSSDKAddressesKeysNotObjects(t *testing.T) {
	c := NewHttpKMSClient(http.DefaultClient, "http://127.0.0.1:1")
	_, err := c.ActivateKey(context.Background(), services.KeyActionInput{ObjectID: "o"})
	require.ErrorIs(t, err, errs.ErrValidateBadRequest)
	_, err = c.CheckKey(context.Background(), services.CheckKeyInput{KeyActionInput: services.KeyActionInput{Identifier: "k"}})
	require.Error(t, err, "Check is a KMIP operation only")
}
