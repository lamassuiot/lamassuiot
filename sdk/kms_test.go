package sdk

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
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
		"delete through an alias on several keys": {http.StatusBadRequest, errs.ErrKeyAliasAmbiguous, errs.ErrKeyAliasAmbiguous, func(c services.KMSService) error {
			return c.DeleteKeyByID(context.Background(), services.GetKeyInput{Identifier: "twice"})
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
