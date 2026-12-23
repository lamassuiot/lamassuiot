package tests

import (
	"crypto/tls"
	"net/http"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
)

// NewTestHTTPClient returns an *http.Client for the assembled test servers, which run
// with authorization disabled (see testAuthzClient). Pass an optional base transport to layer on top of
// (e.g. a *http.Transport with a custom TLSClientConfig); defaults to http.DefaultTransport.
func NewTestHTTPClient(base ...http.RoundTripper) *http.Client {
	var baseTransport http.RoundTripper = http.DefaultTransport
	if len(base) > 0 && base[0] != nil {
		baseTransport = base[0]
	}
	// Instrumented like sdk.BuildHTTPClient, so trace context propagates
	// between services in tests as it does in production.
	return &http.Client{
		Transport: otelhttp.NewTransport(baseTransport),
	}
}

// NewTestHTTPClientInsecure returns a test HTTP client that skips TLS verification.
func NewTestHTTPClientInsecure() *http.Client {
	return NewTestHTTPClient(&http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // #nosec G402 — test-only
		},
	})
}
