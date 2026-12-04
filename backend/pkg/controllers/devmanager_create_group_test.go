package controllers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/require"
)

type createDeviceGroupTestService struct {
	services.DeviceManagerService
	called bool
}

func (svc *createDeviceGroupTestService) CreateDeviceGroup(_ context.Context, input services.CreateDeviceGroupInput) (*models.DeviceGroup, error) {
	svc.called = true
	return &models.DeviceGroup{ID: "generated-id", Name: input.Name}, nil
}

func postDeviceGroup(t *testing.T, svc *createDeviceGroupTestService, body string) *httptest.ResponseRecorder {
	t.Helper()
	routes := &devManagerHttpRoutes{svc: svc}
	router := gin.New()
	router.POST("/v1/device-groups", routes.CreateDeviceGroup)

	req := httptest.NewRequest(http.MethodPost, "/v1/device-groups", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

// The service generates device-group IDs. A client that still sends the
// formerly required id must fail loudly instead of silently getting another ID.
func TestCreateDeviceGroupRejectsClientID(t *testing.T) {
	svc := &createDeviceGroupTestService{}
	rec := postDeviceGroup(t, svc, `{"id":"550e8400-e29b-41d4-a716-446655440000","name":"Production","criteria":[]}`)

	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Contains(t, rec.Body.String(), "id")
	require.False(t, svc.called, "the service must not create a group")
}

func TestCreateDeviceGroupWithoutIDIsCreated(t *testing.T) {
	svc := &createDeviceGroupTestService{}
	rec := postDeviceGroup(t, svc, `{"name":"Production","criteria":[]}`)

	require.Equal(t, http.StatusCreated, rec.Code)
	require.True(t, svc.called)
	require.Contains(t, rec.Body.String(), "generated-id")
}
