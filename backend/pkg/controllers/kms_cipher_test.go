package controllers

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	svcmock "github.com/lamassuiot/lamassuiot/v4/core/pkg/services/mock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func cipherRouter(svc services.KMSService) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	h := NewKMSHttpRoutes(svc)
	r.POST("/keys/:id/encrypt", h.EncryptMessage)
	r.POST("/keys/:id/decrypt", h.DecryptMessage)
	return r
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func TestEncryptRouteCallsTheService(t *testing.T) {
	svc := new(svcmock.MockKMSService)
	cbc, pkcs5 := kmip.ModeCBC, kmip.PaddingPKCS5
	svc.On("EncryptMessage", mock.Anything, services.EncryptInput{KeyActionInput: services.KeyActionInput{Identifier: "k"},
		Parameters: &kmip.CryptographicParameters{BlockCipherMode: &cbc, PaddingMethod: &pkcs5},
		IV:         []byte("0123456789abcdef"), Plaintext: []byte("hello")}).
		Return(&models.EncryptOutput{Ciphertext: []byte("c"), IV: []byte("0123456789abcdef"), Mode: kmip.ModeCBC}, nil)
	rec := call(cipherRouter(svc), "POST", "/keys/k/encrypt",
		fmt.Sprintf(`{"plaintext":%q,"mode":"CBC","padding":"PKCS5","iv":%q}`, b64([]byte("hello")), b64([]byte("0123456789abcdef"))))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var out map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	assert.Equal(t, b64([]byte("c")), out["ciphertext"])
	assert.Equal(t, "CBC", out["mode"])
	svc.AssertExpectations(t)
}

func TestDecryptRouteCallsTheService(t *testing.T) {
	svc := new(svcmock.MockKMSService)
	svc.On("DecryptMessage", mock.Anything, services.DecryptInput{KeyActionInput: services.KeyActionInput{Identifier: "k"},
		Ciphertext: []byte("c"), IV: []byte("iv"), Tag: []byte("tag"), AAD: []byte("ctx")}).
		Return(&models.DecryptOutput{Plaintext: []byte("hello")}, nil)
	rec := call(cipherRouter(svc), "POST", "/keys/k/decrypt",
		fmt.Sprintf(`{"ciphertext":%q,"iv":%q,"tag":%q,"aad":%q}`, b64([]byte("c")), b64([]byte("iv")), b64([]byte("tag")), b64([]byte("ctx"))))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.JSONEq(t, fmt.Sprintf(`{"plaintext":%q}`, b64([]byte("hello"))), rec.Body.String())
}

// Review Focus 4: 64 KiB pass, one byte more is refused before the service is called.
func TestCipherRoutesCapThePayload(t *testing.T) {
	svc := new(svcmock.MockKMSService)
	svc.On("EncryptMessage", mock.Anything, mock.Anything).Return(&models.EncryptOutput{Mode: kmip.ModeGCM}, nil)
	svc.On("DecryptMessage", mock.Anything, mock.Anything).Return(&models.DecryptOutput{}, nil)
	r := cipherRouter(svc)
	for _, path := range []string{"/keys/k/encrypt", "/keys/k/decrypt"} {
		field := "plaintext"
		if strings.HasSuffix(path, "decrypt") {
			field = "ciphertext"
		}
		ok := call(r, "POST", path, fmt.Sprintf(`{%q:%q}`, field, b64(make([]byte, 65536))))
		assert.Equal(t, http.StatusOK, ok.Code, path)
		big := call(r, "POST", path, fmt.Sprintf(`{%q:%q}`, field, b64(make([]byte, 65537))))
		assert.Equal(t, http.StatusBadRequest, big.Code, path)
	}
	svc.AssertNumberOfCalls(t, "EncryptMessage", 1)
	svc.AssertNumberOfCalls(t, "DecryptMessage", 1)
}

func TestCipherRoutesRefuseUnknownModes(t *testing.T) {
	svc := new(svcmock.MockKMSService)
	r := cipherRouter(svc)
	for _, body := range []string{`{"plaintext":"aGk=","mode":"CTR"}`, `{"plaintext":"aGk=","padding":"Zeros"}`, `{"plaintext":"not base64"}`} {
		rec := call(r, "POST", "/keys/k/encrypt", body)
		assert.Equal(t, http.StatusBadRequest, rec.Code, body)
	}
	svc.AssertNotCalled(t, "EncryptMessage", mock.Anything, mock.Anything)
}

func TestCipherErrorsAreFixed(t *testing.T) {
	for err, code := range map[error]int{
		fmt.Errorf("%w: detail", errs.ErrFeatureNotSupported):        http.StatusBadRequest,
		fmt.Errorf("%w: detail", errs.ErrBadCryptographicParameters): http.StatusBadRequest,
		errs.ErrCryptographicFailure:                                 http.StatusBadRequest,
		fmt.Errorf("%w: rsa key", errs.ErrKeyUsageNotAllowed):        http.StatusConflict,
	} {
		svc := new(svcmock.MockKMSService)
		svc.On("DecryptMessage", mock.Anything, mock.Anything).Return(nil, err)
		rec := call(cipherRouter(svc), "POST", "/keys/k/decrypt", `{"ciphertext":"aGk="}`)
		assert.Equal(t, code, rec.Code, err.Error())
		assert.NotContains(t, rec.Body.String(), "detail")
	}
}

// REST keeps requiring a name, now that the service accepts keys without one (KMIP).
func TestCreateKeyRouteNeedsAName(t *testing.T) {
	svc := new(svcmock.MockKMSService)
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/keys", NewKMSHttpRoutes(svc).CreateKey)
	rec := call(r, "POST", "/keys", `{"algorithm":"AES","size":128}`)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	svc.AssertNotCalled(t, "CreateKey", mock.Anything, mock.Anything)
}

// The body is bounded before it is decoded (final review, minor): a huge AAD, which the 64 KiB payload cap does not
// cover, is refused without reaching the service.
func TestCipherRoutesBoundTheBody(t *testing.T) {
	svc := new(svcmock.MockKMSService)
	svc.On("EncryptMessage", mock.Anything, mock.Anything).Return(&models.EncryptOutput{Mode: kmip.ModeGCM}, nil)
	rec := call(cipherRouter(svc), "POST", "/keys/k/encrypt", fmt.Sprintf(`{"plaintext":"aGk=","aad":%q}`, b64(make([]byte, 300*1024))))
	assert.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)
	svc.AssertNotCalled(t, "EncryptMessage", mock.Anything, mock.Anything)
}
