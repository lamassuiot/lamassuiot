package middleware

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	lamassucore "github.com/lamassuiot/lamassuiot/v4/core"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
)

type fakeEngine struct {
	err               error
	authorized        bool
	matchedPrincipals []string
	filterSQL         string
}

func (e *fakeEngine) Authorize(_ context.Context, principalID, namespace, schemaName, action, entityType string, entityKey map[string]string) (bool, error) {
	return e.authorized, e.err
}

func (e *fakeEngine) GetFilter(_ context.Context, principalID, namespace, schemaName, entityType string) (string, error) {
	return e.filterSQL, e.err
}

func (e *fakeEngine) MatchAndAuthorize(_ context.Context, authType, authMaterial, namespace, schemaName, action, entityType string, entityKey map[string]string) (bool, []string, error) {
	return e.authorized, e.matchedPrincipals, e.err
}

func (e *fakeEngine) MatchAndGetFilter(_ context.Context, authType, authMaterial, namespace, schemaName, entityType string) (string, []string, error) {
	return e.filterSQL, e.matchedPrincipals, e.err
}

type fakeHTTPStatusError struct {
	status int
}

func (e fakeHTTPStatusError) Error() string {
	return http.StatusText(e.status)
}

func (e fakeHTTPStatusError) HTTPStatusCode() int {
	return e.status
}

func TestAuthzCheckReturnsUnauthorizedFromAuthzService(t *testing.T) {
	router := testRouterWithAuthzInputs()
	err := fmt.Errorf("remote match and authorize failed: %w", fakeHTTPStatusError{status: http.StatusUnauthorized})
	middleware := NewSimpleAuthzMiddleware(&fakeEngine{err: err}, "pki", "devicemanager", "device", testLogger())

	router.GET("/devices/:id", middleware.AuthzCheck("read"), func(c *gin.Context) {
		c.Status(http.StatusOK)
	})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/devices/device-1", nil)
	router.ServeHTTP(recorder, request)

	assert.Equal(t, http.StatusUnauthorized, recorder.Code)
}

func TestAuthListCheckReturnsUnauthorizedFromAuthzService(t *testing.T) {
	router := testRouterWithAuthzInputs()
	err := fmt.Errorf("remote match and get filter failed: %w", fakeHTTPStatusError{status: http.StatusUnauthorized})
	middleware := NewSimpleAuthzMiddleware(&fakeEngine{err: err}, "pki", "devicemanager", "device", testLogger())

	router.GET("/devices", middleware.AuthListCheck(), func(c *gin.Context) {
		c.Status(http.StatusOK)
	})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/devices", nil)
	router.ServeHTTP(recorder, request)

	assert.Equal(t, http.StatusUnauthorized, recorder.Code)
}

func testRouterWithAuthzInputs() *gin.Engine {
	gin.SetMode(gin.TestMode)

	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set("lamassu.io/ctx/auth-type", "jwt")
		c.Set("lamassu.io/ctx/auth-credential-string", "token")
		c.Next()
	})

	return router
}

// The authz-disabled engine admits every request without credentials and attributes
// it to a system principal, suffixed with the calling service when it declares one,
// so audit records never fall back to "unknown".
func TestNoAuthzEngineAdmitsWithoutCredentials(t *testing.T) {
	for _, test := range []struct {
		source string
		want   []string
	}{
		{source: "", want: []string{"system:authz-disabled"}},
		{source: "service/ca", want: []string{"system:authz-disabled:service/ca"}},
	} {
		router := gin.New()
		middleware := NewSimpleAuthzMiddleware(NoAuthzEngine{}, "pki", "devicemanager", "device", testLogger())
		var got [][]string
		capture := func(c *gin.Context) {
			principals, _ := c.Request.Context().Value(lamassucore.LamassuContextKeyMatchedPrincipals).([]string)
			got = append(got, principals)
			c.Status(http.StatusOK)
		}
		router.GET("/devices/:id", middleware.AuthzCheck("read"), capture)
		router.GET("/devices", middleware.AuthListCheck(), capture)

		for _, path := range []string{"/devices/1", "/devices"} {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			if test.source != "" {
				req.Header.Set("x-lms-source", test.source)
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusOK, rec.Code, path)
		}
		assert.Equal(t, [][]string{test.want, test.want}, got, test.source)
	}
}

func TestAuthzCheckPropagatesMatchedPrincipalsToRequestContext(t *testing.T) {
	router := testRouterWithAuthzInputs()
	engine := &fakeEngine{authorized: true, matchedPrincipals: []string{"principal-a", "principal-b"}}
	mw := NewSimpleAuthzMiddleware(engine, "pki", "devicemanager", "device", testLogger())

	var capturedPrincipals any
	router.GET("/devices/:id", mw.AuthzCheck("read"), func(c *gin.Context) {
		capturedPrincipals = c.Request.Context().Value(lamassucore.LamassuContextKeyMatchedPrincipals)
		c.Status(http.StatusOK)
	})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/devices/device-1", nil)
	router.ServeHTTP(recorder, request)

	assert.Equal(t, http.StatusOK, recorder.Code)
	assert.Equal(t, []string{"principal-a", "principal-b"}, capturedPrincipals)
}

func TestAuthListCheckPropagatesMatchedPrincipalsToRequestContext(t *testing.T) {
	router := testRouterWithAuthzInputs()
	engine := &fakeEngine{matchedPrincipals: []string{"principal-x"}, filterSQL: "1=1"}
	mw := NewSimpleAuthzMiddleware(engine, "pki", "devicemanager", "device", testLogger())

	var capturedPrincipals any
	router.GET("/devices", mw.AuthListCheck(), func(c *gin.Context) {
		capturedPrincipals = c.Request.Context().Value(lamassucore.LamassuContextKeyMatchedPrincipals)
		c.Status(http.StatusOK)
	})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/devices", nil)
	router.ServeHTTP(recorder, request)

	assert.Equal(t, http.StatusOK, recorder.Code)
	assert.Equal(t, []string{"principal-x"}, capturedPrincipals)
}

func testLogger() *logrus.Entry {
	logger := logrus.New()
	logger.SetOutput(httptest.NewRecorder())

	return logrus.NewEntry(logger)
}

// The retired admin-mode header is not a credential: a request that carries it and
// nothing else is rejected before the engine is consulted.
func TestAdminModeHeaderNoLongerBypassesGuards(t *testing.T) {
	router := gin.New()
	middleware := NewSimpleAuthzMiddleware(&fakeEngine{authorized: true}, "pki", "devicemanager", "device", testLogger())
	router.GET("/devices/:id", middleware.AuthzCheck("read"), func(c *gin.Context) { c.Status(http.StatusOK) })
	router.GET("/devices", middleware.AuthListCheck(), func(c *gin.Context) { c.Status(http.StatusOK) })

	for _, path := range []string{"/devices/1", "/devices"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("X-Principal-ID", "admin-mode")
		req.Header.Set("x-lms-source", "service/ca")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusUnauthorized, rec.Code, path)
	}
}
