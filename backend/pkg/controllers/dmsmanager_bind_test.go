package controllers

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	svcmock "github.com/lamassuiot/lamassuiot/v4/core/pkg/services/mock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

func TestBindIdentityToDeviceMapsErrorsToStatus(t *testing.T) {
	gin.SetMode(gin.TestMode)

	tests := []struct {
		name           string
		err            error
		expectedStatus int
	}{
		{"certificate of another device is a bad request", fmt.Errorf("%w: certificate does not belong to device", errs.ErrValidateBadRequest), http.StatusBadRequest},
		{"other errors stay internal errors", fmt.Errorf("boom"), http.StatusInternalServerError},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc := &svcmock.MockDMSManagerService{}
			svc.On("BindIdentityToDevice", mock.Anything, mock.Anything).Return((*models.BindIdentityToDeviceOutput)(nil), tc.err)

			router := gin.New()
			router.POST("/v1/dms/bind-identity", NewDMSManagerHttpRoutes(svc).BindIdentityToDevice)

			req := httptest.NewRequest(http.MethodPost, "/v1/dms/bind-identity", bytes.NewBufferString(`{"device_id":"dev-1","certificate_serial_number":"01","bind_mode":"PROVISIONED"}`))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			assert.Equal(t, tc.expectedStatus, rec.Code)
			svc.AssertExpectations(t)
		})
	}
}
