package controllers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/stretchr/testify/assert"
)

// The KMS service wraps the errors it adds context to, and the status of the response follows the cause.
func TestKMSHandleErrorMapsWrappedErrors(t *testing.T) {
	gin.SetMode(gin.TestMode)

	for name, tc := range map[string]struct {
		err    error
		status int
	}{
		"key not found":            {errs.ErrKeyNotFound, http.StatusNotFound},
		"wrapped key not found":    {fmt.Errorf("failed to delete key: %w", errs.ErrKeyNotFound), http.StatusNotFound},
		"key in use":               {errs.ErrKeyInUse, http.StatusConflict},
		"wrapped key in use":       {fmt.Errorf("failed to delete key: %w", errs.ErrKeyInUse), http.StatusConflict},
		"engine required":          {errs.ErrKeyEngineRequired, http.StatusBadRequest},
		"wrapped validation error": {fmt.Errorf("invalid: %w", errs.ErrValidateBadRequest), http.StatusBadRequest},
		"alias on several keys":    {errs.ErrKeyAliasAmbiguous, http.StatusBadRequest},
		"name taken":               {fmt.Errorf("%w: payments", errs.ErrKeyNameExists), http.StatusConflict},
		"alias taken":              {errs.ErrKeyAliasExists, http.StatusConflict},
		"alias shaped like an id":  {errs.ErrKeyAliasReservedFormat, http.StatusBadRequest},
		"key already held":         {fmt.Errorf("import: %w", errs.ErrKeyAlreadyExists), http.StatusConflict},
		"unknown error":            {fmt.Errorf("boom"), http.StatusInternalServerError},
	} {
		t.Run(name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			ctx, _ := gin.CreateTestContext(recorder)

			NewKMSHttpRoutes(nil).handleError(ctx, tc.err)

			assert.Equal(t, tc.status, recorder.Code)
		})
	}
}
