package helpers

import (
	"bytes"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/sirupsen/logrus"
)

func TestBuildHTTPClientWithTLSOptions(t *testing.T) {
	// Create a mock HTTP client
	mockClient := &http.Client{}

	// Test case 1: InsecureSkipVerify is true
	cfg := cconfig.TLSConfig{
		InsecureSkipVerify: true,
	}
	client, err := BuildHTTPClientWithTLSOptions(mockClient, cfg)
	if err != nil {
		t.Errorf("BuildHTTPClientWithTLSOptions failed with error: %v", err)
	}

	// Verify that the returned client has InsecureSkipVerify set to true
	tlsConfig := client.Transport.(*http.Transport).TLSClientConfig
	if !tlsConfig.InsecureSkipVerify {
		t.Error("BuildHTTPClientWithTLSOptions did not set InsecureSkipVerify to true")
	}

	// Test case 3: CACertificateFile is empty
	cfg = cconfig.TLSConfig{}
	client, err = BuildHTTPClientWithTLSOptions(mockClient, cfg)
	if err != nil {
		t.Errorf("BuildHTTPClientWithTLSOptions failed with error: %v", err)
	}

	// Verify that the returned client has InsecureSkipVerify set to true
	tlsConfig = client.Transport.(*http.Transport).TLSClientConfig
	if tlsConfig.InsecureSkipVerify {
		t.Error("BuildHTTPClientWithTLSOptions is set InsecureSkipVerify to true")
	}
}

// A server whose certificate is signed by a private CA must be trusted once
// that CA is supplied through CACertificateFile.
func TestBuildHTTPClientWithTLSOptionsTrustsCACertificateFile(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	caFile := filepath.Join(t.TempDir(), "ca.crt")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatalf("could not write CA file: %v", err)
	}

	client, err := BuildHTTPClientWithTLSOptions(&http.Client{}, cconfig.TLSConfig{})
	if err != nil {
		t.Fatalf("BuildHTTPClientWithTLSOptions failed with error: %v", err)
	}
	if _, err := client.Get(srv.URL); err == nil {
		t.Fatal("request to a server signed by an untrusted CA succeeded")
	}

	client, err = BuildHTTPClientWithTLSOptions(&http.Client{}, cconfig.TLSConfig{CACertificateFile: caFile})
	if err != nil {
		t.Fatalf("BuildHTTPClientWithTLSOptions failed with error: %v", err)
	}
	res, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("request failed despite CACertificateFile: %v", err)
	}
	res.Body.Close()

	// The transport must keep the defaults (proxy from environment, timeouts).
	if client.Transport.(*http.Transport).Proxy == nil {
		t.Error("BuildHTTPClientWithTLSOptions dropped the default proxy settings")
	}
}

func TestBuildHTTPClientWithTracerLogger(t *testing.T) {
	// Create a mock HTTP client
	mockClient := &http.Client{}

	// Create a mock logger
	mockLogger := logrus.NewEntry(logrus.New())

	// Test case 1: cli.Transport is nil
	client, err := BuildHTTPClientWithTracerLogger(mockClient, mockLogger)
	if err != nil {
		t.Errorf("BuildHTTPClientWithTracerLogger failed with error: %v", err)
	}

	// Verify that the returned client has the loggingRoundTripper as the Transport
	if _, ok := client.Transport.(loggingRoundTripper); !ok {
		t.Error("BuildHTTPClientWithTracerLogger did not set the loggingRoundTripper as the Transport")
	}

	// Test case 2: cli.Transport is not nil
	mockTransport := &http.Transport{}
	mockClient.Transport = mockTransport

	client, err = BuildHTTPClientWithTracerLogger(mockClient, mockLogger)
	if err != nil {
		t.Errorf("BuildHTTPClientWithTracerLogger failed with error: %v", err)
	}

	// Verify that the returned client has the loggingRoundTripper as the Transport
	if _, ok := client.Transport.(loggingRoundTripper); !ok {
		t.Error("BuildHTTPClientWithTracerLogger did not set the loggingRoundTripper as the Transport")
	}
}

// Logging must leave even large responses intact.
func TestLoggingRoundTripperPreservesLargeBodies(t *testing.T) {
	payload := bytes.Repeat([]byte("a"), 3<<20)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	for _, level := range []logrus.Level{logrus.InfoLevel, logrus.TraceLevel} {
		logger := logrus.New()
		logger.SetOutput(io.Discard)
		logger.SetLevel(level)

		client, err := BuildHTTPClientWithTracerLogger(&http.Client{}, logrus.NewEntry(logger))
		if err != nil {
			t.Fatalf("BuildHTTPClientWithTracerLogger failed with error: %v", err)
		}

		res, err := client.Get(srv.URL)
		if err != nil {
			t.Fatalf("request failed at level %s: %v", level, err)
		}
		body, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil {
			t.Fatalf("reading body failed at level %s: %v", level, err)
		}
		if !bytes.Equal(body, payload) {
			t.Errorf("body altered at level %s: got %d bytes, want %d", level, len(body), len(payload))
		}
	}
}

func TestSensitiveClientLogs(t *testing.T) {
	for _, level := range []logrus.Level{logrus.DebugLevel, logrus.TraceLevel} {
		t.Run(level.String(), func(t *testing.T) {
			var out bytes.Buffer
			l := logrus.New()
			l.SetOutput(&out)
			l.SetLevel(level)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil || !bytes.Contains(body, []byte("hidden-key")) || r.Header.Get("Authorization") != "hidden-header" {
					t.Error("request changed")
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Set-Cookie", "hidden-cookie")
				_, _ = w.Write([]byte(`{"token":"hidden-response"}`))
			}))
			defer srv.Close()
			client, err := BuildHTTPClientWithTracerLogger(srv.Client(), logrus.NewEntry(l))
			if err != nil {
				t.Fatal(err)
			}
			req, err := http.NewRequest("POST", srv.URL+"/hidden-path?sig=hidden-query", bytes.NewBufferString(`{"key":"hidden-key"}`))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "hidden-header")
			res, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			b, err := io.ReadAll(res.Body)
			if err != nil || !bytes.Contains(b, []byte("hidden-response")) {
				t.Fatal("response changed")
			}
			if bytes.Contains(out.Bytes(), []byte("hidden-")) || !bytes.Contains(out.Bytes(), []byte("POST")) {
				t.Errorf("unexpected HTTP logs: %s", out.String())
			}
		})
	}
}
