package devicemanager

import (
	"context"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/assert"
)

// The HTTP SDK returns a known error only when both the status code and the
// {"err": ...} body match, so errors.Is checks the whole HTTP response.

func TestCreateDeviceDuplicateIDReturnsConflict(t *testing.T) {
	ctx := context.Background()
	dmgr, _, err := StartDeviceManagerServiceTestServer(t)
	if err != nil {
		t.Fatalf("could not create Device Manager test server: %s", err)
	}

	input := services.CreateDeviceInput{
		ID:        "duplicated-device",
		Alias:     "duplicated-device",
		DMSID:     "test",
		Icon:      "test",
		IconColor: "#000000",
	}
	if _, err := dmgr.HttpDeviceManagerSDK.CreateDevice(ctx, input); err != nil {
		t.Fatalf("could not create device: %s", err)
	}

	_, err = dmgr.HttpDeviceManagerSDK.CreateDevice(ctx, input)
	assert.ErrorIs(t, err, errs.ErrDeviceAlreadyExists)
}

func TestCreateDeviceInvalidInputReturnsBadRequest(t *testing.T) {
	ctx := context.Background()
	dmgr, _, err := StartDeviceManagerServiceTestServer(t)
	if err != nil {
		t.Fatalf("could not create Device Manager test server: %s", err)
	}

	_, err = dmgr.HttpDeviceManagerSDK.CreateDevice(ctx, services.CreateDeviceInput{ID: "device-without-dms"})
	assert.ErrorIs(t, err, errs.ErrValidateBadRequest)
}
