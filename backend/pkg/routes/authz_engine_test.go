package routes

import (
	"context"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/config"
	middleware "github.com/lamassuiot/lamassuiot/v4/connectors/authz/sdk/gin-middleware"
	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/require"
)

// The authz client must trust ca_cert_file and present its mtls_options
// certificate, like every other service client built from cconfig.HTTPClient.
func TestRemoteAuthzEngineUsesConfiguredCAAndClientCertificate(t *testing.T) {
	dir := t.TempDir()
	clientKey, err := helpers.GenerateECDSAKey(elliptic.P256())
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "authz-client"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientDER, err := x509.CreateCertificate(rand.Reader, template, template, clientKey.Public(), clientKey)
	require.NoError(t, err)
	clientCert, err := x509.ParseCertificate(clientDER)
	require.NoError(t, err)
	clientKeyPEM, err := helpers.PrivateKeyToPEM(clientKey)
	require.NoError(t, err)
	certPath := filepath.Join(dir, "client.crt")
	keyPath := filepath.Join(dir, "client.key")
	require.NoError(t, os.WriteFile(certPath, []byte(helpers.CertificateToPEM(clientCert)), 0600))
	require.NoError(t, os.WriteFile(keyPath, []byte(clientKeyPEM), 0600))

	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(clientCert)
	peerCN := make(chan string, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peerCN <- r.TLS.PeerCertificates[0].Subject.CommonName
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCAs}
	server.StartTLS()
	t.Cleanup(server.Close)

	caPath := filepath.Join(dir, "server-ca.crt")
	require.NoError(t, os.WriteFile(caPath, []byte(helpers.CertificateToPEM(server.Certificate())), 0600))
	host, portStr, err := net.SplitHostPort(server.Listener.Addr().String())
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)

	authzConf := config.AuthzClient{}
	authzConf.Protocol = cconfig.HTTPS
	authzConf.Hostname = host
	authzConf.Port = port
	authzConf.CACertificateFile = caPath
	authzConf.AuthMode = cconfig.MTLS
	authzConf.AuthMTLSOptions.CertFile = certPath
	authzConf.AuthMTLSOptions.KeyFile = keyPath

	engine := newRemoteAuthzEngine(authzConf, "test", logrus.NewEntry(logrus.New()))
	_, _, err = engine.MatchAndGetFilter(context.Background(), "jwt", "token", "pki", "pki", "ca")

	require.NoError(t, err)
	require.Equal(t, "authz-client", <-peerCN)
}

// TLS settings only apply to HTTPS, so an HTTP authz client must start even
// when its CA or client certificate files cannot be read.
func TestRemoteAuthzEngineIgnoresTLSSettingsOverHTTP(t *testing.T) {
	logger := logrus.New()
	exited := false
	logger.ExitFunc = func(int) { exited = true }

	authzConf := config.AuthzClient{}
	authzConf.Protocol = cconfig.HTTP
	authzConf.Hostname = "localhost"
	authzConf.Port = 8085
	authzConf.CACertificateFile = filepath.Join(t.TempDir(), "missing-ca.crt")
	authzConf.AuthMode = cconfig.MTLS
	authzConf.AuthMTLSOptions.CertFile = filepath.Join(t.TempDir(), "missing.crt")
	authzConf.AuthMTLSOptions.KeyFile = filepath.Join(t.TempDir(), "missing.key")

	engine := newRemoteAuthzEngine(authzConf, "test", logrus.NewEntry(logger))

	require.False(t, exited, "an HTTP authz client must not fail on TLS settings it does not use")
	require.NotNil(t, engine)
}

// A client certificate cannot be sent over plain HTTP, so mtls over http must
// warn like the other unsupported auth modes do.
func TestRemoteAuthzEngineWarnsAboutMTLSOverHTTP(t *testing.T) {
	logger, hook := logtest.NewNullLogger()

	authzConf := config.AuthzClient{}
	authzConf.Protocol = cconfig.HTTP
	authzConf.Hostname = "localhost"
	authzConf.Port = 8085
	authzConf.AuthMode = cconfig.MTLS

	newRemoteAuthzEngine(authzConf, "test", logrus.NewEntry(logger))

	entry := hook.LastEntry()
	require.NotNil(t, entry, "expected a warning about the unused mTLS credentials")
	require.Equal(t, logrus.WarnLevel, entry.Level)
	require.Contains(t, entry.Message, "sent without client credentials")
}

// An engine injected in code (tests, monolithic without authz) is used as is,
// without building a remote client from the connection settings.
func TestNewRemoteAuthzEngineReturnsInjectedEngine(t *testing.T) {
	authzConf := config.AuthzClient{Engine: middleware.NoAuthzEngine{}}

	engine := newRemoteAuthzEngine(authzConf, "test", logrus.NewEntry(logrus.New()))

	require.Equal(t, middleware.NoAuthzEngine{}, engine)
}
