package controllers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	svcmock "github.com/lamassuiot/lamassuiot/v4/core/pkg/services/mock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

func lifecycleRouter(svc services.KMSService) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	h := NewKMSHttpRoutes(svc)
	r.POST("/keys/:id/activate", h.ActivateKey)
	r.POST("/keys/:id/deactivate", h.DeactivateKey)
	r.POST("/keys/:id/revoke", h.RevokeKey)
	r.POST("/keys/:id/destroy", h.DestroyKey)
	r.GET("/keys/:id/attributes", h.GetKeyAttributes)
	r.POST("/keys/:id/sign", h.SignMessage)
	return r
}

func call(r *gin.Engine, method, path, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
	return rec
}

var key = &models.Key{ID: "k", State: "Active"}

func TestKMSLifecycleRoutesCallTheService(t *testing.T) {
	when := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	byKey := services.KeyActionInput{Identifier: "k"}
	for name, tc := range map[string]struct {
		method, path, body string
		mockMethod         string
		input              any
		output             any
	}{
		"activate":                 {"POST", "/keys/k/activate", "", "ActivateKey", byKey, key},
		"deactivate default":       {"POST", "/keys/k/deactivate", "", "RevokeKey", services.RevokeKeyInput{KeyActionInput: byKey, Reason: kmip.RevocationCessationOfOperation}, key},
		"deactivate with a reason": {"POST", "/keys/k/deactivate", `{"reason":"Superseded","message":"m"}`, "RevokeKey", services.RevokeKeyInput{KeyActionInput: byKey, Reason: kmip.RevocationSuperseded, Message: "m"}, key},
		"revoke": {"POST", "/keys/k/revoke", `{"reason":"KeyCompromise","compromise_occurrence_date":"2026-06-01T00:00:00Z"}`, "RevokeKey",
			services.RevokeKeyInput{KeyActionInput: byKey, Reason: kmip.RevocationKeyCompromise, CompromiseOccurrenceDate: &when}, key},
		"destroy":    {"POST", "/keys/k/destroy", "", "DestroyKey", byKey, key},
		"attributes": {"GET", "/keys/k/attributes?name=State&name=Name", "", "GetKeyAttributes", services.GetKeyAttributesInput{KeyActionInput: byKey, Names: []string{"State", "Name"}}, &services.KeyAttributes{ID: "k"}},
		"sign": {"POST", "/keys/k/sign", `{"algorithm":"ECDSA_SHA_256","message":"bQ==","message_type":"raw"}`, "SignMessage",
			services.SignMessageInput{Identifier: "k", Algorithm: "ECDSA_SHA_256", Message: []byte("m"), MessageType: models.Raw}, &models.MessageSignature{}},
	} {
		t.Run(name, func(t *testing.T) {
			svc := new(svcmock.MockKMSService)
			svc.On(tc.mockMethod, mock.Anything, tc.input).Return(tc.output, nil)
			rec := call(lifecycleRouter(svc), tc.method, tc.path, tc.body)
			assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			svc.AssertExpectations(t)
		})
	}
}

func TestKMSLifecycleRoutesRejectBadBodies(t *testing.T) {
	long := strings.Repeat("x", 256)
	for name, tc := range map[string]struct{ path, body string }{
		"deactivate with a compromise reason": {"/keys/k/deactivate", `{"reason":"KeyCompromise"}`},
		"deactivate with an unknown reason":   {"/keys/k/deactivate", `{"reason":"Bored"}`},
		"deactivate with a long message":      {"/keys/k/deactivate", `{"message":"` + long + `"}`},
		"revoke without reason":               {"/keys/k/revoke", `{}`},
		"revoke with a non-compromise reason": {"/keys/k/revoke", `{"reason":"Superseded"}`},
	} {
		t.Run(name, func(t *testing.T) {
			svc := new(svcmock.MockKMSService)
			rec := call(lifecycleRouter(svc), "POST", tc.path, tc.body)
			assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			svc.AssertExpectations(t) // the service is never called
		})
	}
}

func TestKMSHandleErrorMapsLifecycleErrors(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, err := range []error{errs.ErrKeyWrongState, errs.ErrKeyDestroyed, errs.ErrKeyUsageNotAllowed,
		errs.ErrKeyUsageLimitExceeded, errs.ErrKeyStateChanged} {
		t.Run(err.Error(), func(t *testing.T) {
			rec := httptest.NewRecorder()
			ctx, _ := gin.CreateTestContext(rec)
			NewKMSHttpRoutes(nil).handleError(ctx, err)
			assert.Equal(t, http.StatusConflict, rec.Code)
		})
	}
}

// An empty chunked body (ContentLength -1) deactivates with the default reason, as an empty body does (PR review F12).
func TestDeactivateWithAnEmptyChunkedBody(t *testing.T) {
	svc := new(svcmock.MockKMSService)
	svc.On("RevokeKey", mock.Anything, services.RevokeKeyInput{KeyActionInput: services.KeyActionInput{Identifier: "k"},
		Reason: kmip.RevocationCessationOfOperation}).Return(key, nil)
	req := httptest.NewRequest("POST", "/keys/k/deactivate", strings.NewReader(""))
	req.ContentLength = -1
	req.TransferEncoding = []string{"chunked"}
	rec := httptest.NewRecorder()
	lifecycleRouter(svc).ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}
