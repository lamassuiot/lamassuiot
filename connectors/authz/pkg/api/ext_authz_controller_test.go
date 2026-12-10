// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/engine"
	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/service"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExtAuthzCheck_AllowsEnvoyHTTPServiceRequest(t *testing.T) {
	router := testExtAuthzRouter(t)

	req := httptest.NewRequest(http.MethodGet, "/ext_authz/check", nil)
	req.Header.Set("authorization", "Bearer good")
	req.Header.Set("x-envoy-original-path", "/api/v1/resource")
	rec := httptest.NewRecorder()

	router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "principal-1", rec.Header().Get("X-Principal-ID"))
	assert.Empty(t, rec.Body.String())
}

func TestExtAuthzCheck_AllowsOriginalURLAfterCheckRoute(t *testing.T) {
	router := testExtAuthzRouter(t)

	req := httptest.NewRequest(http.MethodGet, "/ext_authz/check/api/v1/resource?pagination=true&limit=10&offset=0&sort=asc", nil)
	req.Header.Set("authorization", "Bearer good")
	rec := httptest.NewRecorder()

	router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "principal-1", rec.Header().Get("X-Principal-ID"))
	assert.Empty(t, rec.Body.String())
}

func TestExtAuthzCheck_DeniesMissingCredentialLikeEnvoyExample(t *testing.T) {
	router := testExtAuthzRouter(t)

	req := httptest.NewRequest(http.MethodGet, "/ext_authz/check", nil)
	req.Header.Set("x-envoy-original-path", "/api/v1/resource")
	rec := httptest.NewRecorder()

	router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Empty(t, rec.Body.String())
}

func TestExtAuthzCheck_DeniesWhenNoFineGrainedHTTPActionGrantsRoute(t *testing.T) {
	router := testExtAuthzRouter(t)

	req := httptest.NewRequest(http.MethodDelete, "/ext_authz/check", nil)
	req.Header.Set("authorization", "Bearer good")
	req.Header.Set("x-envoy-original-path", "/api/v1/resource")
	rec := httptest.NewRecorder()

	router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Empty(t, rec.Header().Get("X-Principal-ID"))
	assert.Empty(t, rec.Body.String())
}

func TestExtAuthzCheck_LogsDecisionDetails(t *testing.T) {
	var buf bytes.Buffer
	logger := logrus.New()
	logger.SetOutput(&buf)
	logger.SetFormatter(&logrus.JSONFormatter{})
	router := testExtAuthzRouterWithLogger(t, logrus.NewEntry(logger))

	req := httptest.NewRequest(http.MethodGet, "/ext_authz/check", nil)
	req.Header.Set("authorization", "Bearer good")
	req.Header.Set("x-envoy-original-path", "/api/v1/resource")
	rec := httptest.NewRecorder()

	router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)

	var fields map[string]any
	require.NoError(t, json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &fields))
	assert.Equal(t, "GET", fields["ext_authz_method"])
	assert.Equal(t, "/ext_authz/check", fields["ext_authz_incoming_url"])
	assert.Equal(t, "/api/v1/resource", fields["ext_authz_original_url"])
	assert.Equal(t, "/api/v1/resource", fields["ext_authz_path"])
	assert.Equal(t, "allow", fields["decision"])
	assert.Equal(t, true, fields["allowed"])
	assert.Equal(t, "principal-1", fields["matched_principal"])
	assert.Equal(t, "policy-1", fields["matched_policy_id"])
	assert.Equal(t, float64(http.StatusOK), fields["status_code"])
	assert.Contains(t, fields, "decision_duration_ms")
	assert.Contains(t, fields["evaluated_policy_ids"], "policy-1")
}

func TestExtAuthzCheck_LogsOriginalURLAfterCheckRoute(t *testing.T) {
	var buf bytes.Buffer
	logger := logrus.New()
	logger.SetOutput(&buf)
	logger.SetFormatter(&logrus.JSONFormatter{})
	router := testExtAuthzRouterWithLogger(t, logrus.NewEntry(logger))

	req := httptest.NewRequest(http.MethodGet, "/ext_authz/check/api/v1/resource?pagination=true&limit=10&offset=0&sort=asc", nil)
	req.Header.Set("authorization", "Bearer good")
	rec := httptest.NewRecorder()

	router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)

	var fields map[string]any
	require.NoError(t, json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &fields))
	assert.Equal(t, "/ext_authz/check/api/v1/resource?pagination=true&limit=10&offset=0&sort=asc", fields["ext_authz_incoming_url"])
	assert.Equal(t, "/api/v1/resource?pagination=true&limit=10&offset=0&sort=asc", fields["ext_authz_original_url"])
	assert.Equal(t, "/api/v1/resource", fields["ext_authz_path"])
}

func TestExtAuthzCheck_QueryTokenOnlyOnOptedInRoutes(t *testing.T) {
	router := testExtAuthzRouter(t)

	t.Run("opted-in route accepts access_token", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/ext_authz/check", nil)
		req.Header.Set("x-envoy-original-path", "/ws/connect?access_token=good")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "principal-1", rec.Header().Get("X-Principal-ID"))
	})

	t.Run("opted-in route denies an unknown token", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/ext_authz/check", nil)
		req.Header.Set("x-envoy-original-path", "/ws/connect?access_token=bad")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusForbidden, rec.Code)
	})

	t.Run("opted-in route without a token is denied", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/ext_authz/check", nil)
		req.Header.Set("x-envoy-original-path", "/ws/connect")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusForbidden, rec.Code)
	})

	t.Run("other routes ignore access_token", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/ext_authz/check", nil)
		req.Header.Set("x-envoy-original-path", "/api/v1/resource?access_token=good")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusForbidden, rec.Code)
	})

	t.Run("a non-matching method ignores access_token", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/ext_authz/check", nil)
		req.Header.Set("x-envoy-original-path", "/ws/connect?access_token=good")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusForbidden, rec.Code)
	})

	t.Run("the Authorization header wins over the query", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/ext_authz/check", nil)
		req.Header.Set("authorization", "Bearer good")
		req.Header.Set("x-envoy-original-path", "/ws/connect?access_token=bad")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code)
	})
}

// A request granted only through a schema whose route did not opt into query tokens must not
// accept one, even if another schema's route for the same request did opt in.
func TestExtAuthzCheck_QueryTokenNotAcceptedForOverlappingRouteThatDidNotOptIn(t *testing.T) {
	gin.SetMode(gin.TestMode)
	other := filepath.Join(t.TempDir(), "other-http-schema.json")
	require.NoError(t, os.WriteFile(other, []byte(`[{
		"name": "other-http",
		"routes": [{"name": "ws-other", "methods": ["GET"], "path": "/ws/connect", "match_type": "exact", "action": "ws-other"}]
	}]`), 0o600))
	eng, err := engine.NewEngine(nil, nil, engine.WithHTTPSchemas([]string{writeExtAuthzHTTPSchema(t), other}))
	require.NoError(t, err)

	// The principal is granted the overlapping route only, not the opted-in ws-connect.
	policy := &models.Policy{
		ID:        "policy-1",
		Name:      "Policy 1",
		HTTPRules: []*models.HTTPRule{{SchemaName: "other-http", Actions: []string{"ws-other"}}},
	}
	resolver := service.NewIdentityResolver(testPrincipalMatcher{}, testGrantStore{}, testPolicyLoader{policy: policy})
	router := gin.New()
	router.Any("/ext_authz/check", NewExtAuthzController(eng, resolver, logrus.NewEntry(logrus.New())).Check)

	t.Run("the Bearer header is granted through the overlapping route", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/ext_authz/check", nil)
		req.Header.Set("authorization", "Bearer good")
		req.Header.Set("x-envoy-original-path", "/ws/connect")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code)
	})

	t.Run("the query token is not", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/ext_authz/check", nil)
		req.Header.Set("x-envoy-original-path", "/ws/connect?access_token=good")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusForbidden, rec.Code)
	})
}

// The query token is only a fallback for requests that carry no credential header at all: a
// broken client certificate or a non-Bearer Authorization header must stay an error, not be
// replaced by another identity from the query.
func TestExtAuthzCheck_QueryTokenDoesNotReplaceAPresentCredential(t *testing.T) {
	router := testExtAuthzRouter(t)
	cases := map[string]struct{ header, value string }{
		"client certificate header without Cert": {"x-forwarded-client-cert", `Hash=abc;Subject="CN=device"`},
		"non-Bearer Authorization header":        {"authorization", "Basic dXNlcjpwYXNz"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/ext_authz/check", nil)
			req.Header.Set(tc.header, tc.value)
			req.Header.Set("x-envoy-original-path", "/ws/connect?access_token=good")
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusForbidden, rec.Code)
			assert.Empty(t, rec.Header().Get("X-Principal-ID"))
		})
	}
}

func TestExtAuthzCheck_NeverLogsTheQueryAccessToken(t *testing.T) {
	cases := map[string]struct {
		target   string
		original string
		status   int
	}{
		"allowed, original path header":  {"/ext_authz/check", "/ws/connect?access_token=good", http.StatusOK},
		"denied, unknown token":          {"/ext_authz/check", "/ws/connect?access_token=bad", http.StatusForbidden},
		"allowed, path after check":      {"/ext_authz/check/ws/connect?access_token=good", "", http.StatusOK},
		"token among other parameters":   {"/ext_authz/check", "/ws/connect?x=1&access_token=good&y=2#f", http.StatusOK},
		"percent-encoded parameter name": {"/ext_authz/check", "/ws/connect?access%5Ftoken=good", http.StatusOK},
		"encoded name after check path":  {"/ext_authz/check/ws/connect?%61ccess_token=good", "", http.StatusOK},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := logrus.New()
			logger.SetOutput(&buf)
			logger.SetLevel(logrus.TraceLevel)
			logger.SetFormatter(&logrus.JSONFormatter{})
			router := testExtAuthzRouterWithLogger(t, logrus.NewEntry(logger))

			req := httptest.NewRequest(http.MethodGet, tc.target, nil)
			if tc.original != "" {
				req.Header.Set("x-envoy-original-path", tc.original)
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			// The decision still uses the real token.
			require.Equal(t, tc.status, rec.Code)
			logs := buf.String()
			require.NotEmpty(t, logs)
			assert.NotContains(t, logs, "token=good")
			assert.NotContains(t, logs, "token=bad")
			assert.Contains(t, logs, "=REDACTED")
		})
	}
}

func TestRedactAccessToken(t *testing.T) {
	assert.Equal(t, "/ws/connect?access_token=REDACTED", redactAccessToken("/ws/connect?access_token=abc.def-ghi"))
	assert.Equal(t, "/p?a=1&access_token=REDACTED&b=2", redactAccessToken("/p?a=1&access_token=secret&b=2"))
	assert.Equal(t, "/p?access_token=REDACTED#frag", redactAccessToken("/p?access_token=secret#frag"))
	assert.Equal(t, "/p?other_access_token=keep&limit=10", redactAccessToken("/p?other_access_token=keep&limit=10"))
	assert.Equal(t, "/api/v1/resource", redactAccessToken("/api/v1/resource"))
	assert.Equal(t, "/p?access%5Ftoken=REDACTED", redactAccessToken("/p?access%5Ftoken=secret"))
	assert.Equal(t, "/p?%61ccess_token=REDACTED&b=2", redactAccessToken("/p?%61ccess_token=secret&b=2"))
	assert.Equal(t, "/p?access_token=REDACTED&access_token=REDACTED", redactAccessToken("/p?access_token=one&access_token=two"))
	assert.Equal(t, "/p?a=1&bad%zz=REDACTED", redactAccessToken("/p?a=1&bad%zz=maybe-secret"))
	assert.Equal(t, "/p?x=1&access_token=REDACTED", redactAccessToken("/p?x=1&access_token"))
}

func testExtAuthzRouter(t *testing.T) *gin.Engine {
	t.Helper()

	return testExtAuthzRouterWithLogger(t, logrus.NewEntry(logrus.New()))
}

func testExtAuthzRouterWithLogger(t *testing.T, logger *logrus.Entry) *gin.Engine {
	t.Helper()

	gin.SetMode(gin.TestMode)
	eng, err := engine.NewEngine(nil, nil, engine.WithHTTPSchemas([]string{writeExtAuthzHTTPSchema(t)}))
	require.NoError(t, err)

	policy := &models.Policy{
		ID:   "policy-1",
		Name: "Policy 1",
		HTTPRules: []*models.HTTPRule{
			{
				SchemaName: "test-http",
				Actions:    []string{"resource-read", "ws-connect"},
			},
		},
	}
	resolver := service.NewIdentityResolver(testPrincipalMatcher{}, testGrantStore{}, testPolicyLoader{policy: policy})
	ctrl := NewExtAuthzController(eng, resolver, logger)

	router := gin.New()
	router.Any("/ext_authz/check", ctrl.Check)
	router.Any("/ext_authz/check/*original_url", ctrl.Check)
	return router
}

func writeExtAuthzHTTPSchema(t *testing.T) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "http-schema.json")
	content := `[
		{
			"name": "test-http",
			"routes": [
				{
					"name": "resource-read",
					"methods": ["GET"],
					"path": "/api/v1/resource",
					"match_type": "exact",
					"action": "resource-read"
				},
				{
					"name": "ws-connect",
					"methods": ["GET"],
					"path": "/ws/connect",
					"match_type": "exact",
					"action": "ws-connect",
					"query_token": true
				}
			]
		}
	]`
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

type testPrincipalMatcher struct{}

func (testPrincipalMatcher) MatchPrincipals(_ context.Context, authMaterial any, authType string) ([]string, error) {
	if authType == "oidc" && authMaterial == "Bearer good" {
		return []string{"principal-1"}, nil
	}
	return nil, nil
}

type testPolicyLoader struct {
	policy *models.Policy
}

func (l testPolicyLoader) GetPolicy(_ context.Context, policyID string) (*models.Policy, error) {
	if policyID == l.policy.ID {
		return l.policy, nil
	}
	return nil, service.ErrNoMatch
}

type testGrantStore struct{}

func (testGrantStore) Grant(context.Context, string, string, string) error {
	return nil
}

func (testGrantStore) Revoke(context.Context, string, string) error {
	return nil
}

func (testGrantStore) GrantBatch(context.Context, string, []string, string) error {
	return nil
}

func (testGrantStore) RevokeBatch(context.Context, string, []string) error {
	return nil
}

func (testGrantStore) Has(context.Context, string, string) (bool, error) {
	return false, nil
}

func (testGrantStore) ListForPrincipal(context.Context, string, *resources.QueryParameters) ([]models.PrincipalPolicy, string, error) {
	return []models.PrincipalPolicy{{PrincipalID: "principal-1", PolicyID: "policy-1"}}, "", nil
}

func (testGrantStore) ListForPolicy(context.Context, string) ([]*models.Principal, error) {
	return nil, nil
}

func (testGrantStore) CountForPrincipal(context.Context, string) (int64, error) {
	return 0, nil
}

func (testGrantStore) CountForPolicy(context.Context, string) (int64, error) {
	return 0, nil
}
