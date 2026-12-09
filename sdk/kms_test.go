package sdk

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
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
		"attributes": {"GET /v1/keys/k/attributes?name=State&name=Name", "", func(c services.KMSService) error {
			_, err := c.GetKeyAttributes(context.Background(), services.GetKeyAttributesInput{KeyActionInput: services.KeyActionInput{Identifier: "k"},
				Names: []string{"State", "Name"}})
			return err
		}},
		"sign": {"POST /v1/keys/k/sign", `{"algorithm":"ECDSA_SHA_256","message":"bQ==","message_type":"raw"}`, func(c services.KMSService) error {
			_, err := c.SignMessage(context.Background(), services.SignMessageInput{Identifier: "k", Algorithm: "ECDSA_SHA_256",
				Message: []byte("m"), MessageType: models.Raw})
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

func TestKMSSDKEncryptDecrypt(t *testing.T) {
	var got []string
	var bodies []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.RequestURI())
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
		if strings.HasSuffix(r.URL.Path, "/encrypt") {
			_, _ = w.Write([]byte(`{"ciphertext":"Yw==","iv":"aXY=","tag":"dGFn","mode":"GCM"}`))
			return
		}
		_, _ = w.Write([]byte(`{"plaintext":"aGk="}`))
	}))
	defer server.Close()
	c := NewHttpKMSClient(server.Client(), server.URL)
	cbc := kmip.ModeCBC

	out, err := c.EncryptMessage(context.Background(), services.EncryptInput{KeyActionInput: services.KeyActionInput{Identifier: "k"},
		Plaintext: []byte("hi"), AAD: []byte("a"), Parameters: &kmip.CryptographicParameters{BlockCipherMode: &cbc}})
	require.NoError(t, err)
	require.Equal(t, &models.EncryptOutput{Ciphertext: []byte("c"), IV: []byte("iv"), Tag: []byte("tag"), Mode: kmip.ModeGCM}, out)
	plain, err := c.DecryptMessage(context.Background(), services.DecryptInput{KeyActionInput: services.KeyActionInput{Identifier: "k"},
		Ciphertext: []byte("c"), IV: []byte("iv"), Tag: []byte("tag")})
	require.NoError(t, err)
	require.Equal(t, []byte("hi"), plain.Plaintext)

	require.Equal(t, []string{"POST /v1/keys/k/encrypt", "POST /v1/keys/k/decrypt"}, got)
	require.JSONEq(t, `{"plaintext":"aGk=","aad":"YQ==","mode":"CBC"}`, bodies[0])
	require.JSONEq(t, `{"ciphertext":"Yw==","iv":"aXY=","tag":"dGFn"}`, bodies[1])

	_, err = c.EncryptMessage(context.Background(), services.EncryptInput{KeyActionInput: services.KeyActionInput{ObjectID: "o"}, Plaintext: []byte("x")})
	require.ErrorIs(t, err, errs.ErrValidateBadRequest, "REST addresses keys, not objects")
}

func TestKMSSDKCipherErrors(t *testing.T) {
	for status, want := range map[int]error{
		http.StatusBadRequest: errs.ErrCryptographicFailure,
		http.StatusConflict:   errs.ErrKeyUsageNotAllowed,
	} {
		for _, wanted := range []error{want, errs.ErrFeatureNotSupported, errs.ErrBadCryptographicParameters} {
			if status == http.StatusConflict && wanted != want {
				continue
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
				_ = json.NewEncoder(w).Encode(map[string]string{"err": wanted.Error()})
			}))
			_, err := NewHttpKMSClient(server.Client(), server.URL).DecryptMessage(context.Background(),
				services.DecryptInput{KeyActionInput: services.KeyActionInput{Identifier: "k"}, Ciphertext: []byte("c")})
			require.ErrorIs(t, err, wanted)
			server.Close()
		}
	}
}

// REST addresses keys, not objects: Sign and Verify refuse an ObjectID instead of posting to /v1/keys//sign.
func TestKMSSDKSignRefusesObjectID(t *testing.T) {
	c := NewHttpKMSClient(http.DefaultClient, "http://127.0.0.1:1")
	_, err := c.SignMessage(context.Background(), services.SignMessageInput{ObjectID: "o", Algorithm: "ECDSA_SHA_256", Message: []byte("m"), MessageType: models.Raw})
	require.ErrorIs(t, err, errs.ErrValidateBadRequest)
	_, err = c.VerifySignature(context.Background(), services.VerifySignInput{ObjectID: "o", Algorithm: "ECDSA_SHA_256", Message: []byte("m"), Signature: []byte("s"), MessageType: models.Raw})
	require.ErrorIs(t, err, errs.ErrValidateBadRequest)
}
