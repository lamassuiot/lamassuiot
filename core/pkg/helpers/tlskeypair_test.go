package helpers

import (
	"crypto/elliptic"
	"crypto/tls"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/require"
)

func keyPairPEM(t *testing.T, cn string) (certPEM, keyPEM string) {
	t.Helper()
	key, err := GenerateECDSAKey(elliptic.P256())
	require.NoError(t, err)
	cert, err := GenerateSelfSignedCertificate(key, cn)
	require.NoError(t, err)
	keyPEM, err = PrivateKeyToPEM(key)
	require.NoError(t, err)
	return CertificateToPEM(cert), keyPEM
}

func newTestKeyPair(t *testing.T) (pair *ReloadingKeyPair, certFile, keyFile string, logs *logrustest.Hook) {
	t.Helper()
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	certPEM, keyPEM := keyPairPEM(t, "initial")
	require.NoError(t, os.WriteFile(certFile, []byte(certPEM), 0o600))
	require.NoError(t, os.WriteFile(keyFile, []byte(keyPEM), 0o600))

	logger := logrus.New()
	logger.Out = io.Discard
	logs = logrustest.NewLocal(logger)
	pair, err := NewReloadingKeyPair(certFile, keyFile, logrus.NewEntry(logger))
	require.NoError(t, err)
	return pair, certFile, keyFile, logs
}

func servedCN(t *testing.T, pair *ReloadingKeyPair) string {
	t.Helper()
	cert, err := pair.GetCertificate(nil)
	require.NoError(t, err)
	return cert.Leaf.Subject.CommonName
}

func TestNewReloadingKeyPairRejectsUnreadableFiles(t *testing.T) {
	_, err := NewReloadingKeyPair("/missing/tls.crt", "/missing/tls.key", logrus.NewEntry(logrus.New()))
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestReloadingKeyPairParsesOnlyChangedFiles(t *testing.T) {
	pair, _, _, _ := newTestKeyPair(t)
	first, err := pair.GetCertificate(nil)
	require.NoError(t, err)
	second, err := pair.GetCertificate(nil)
	require.NoError(t, err)
	require.Same(t, first, second)
}

// While a rotation is half written the certificate and the key do not match:
// the previous pair stays in use until both files are in place.
func TestReloadingKeyPairKeepsLastValidPairUntilRotationCompletes(t *testing.T) {
	pair, certFile, keyFile, logs := newTestKeyPair(t)
	certPEM, keyPEM := keyPairPEM(t, "renewed")

	require.NoError(t, os.WriteFile(certFile, []byte(certPEM), 0o600))
	require.Equal(t, "initial", servedCN(t, pair))
	require.Equal(t, "initial", servedCN(t, pair))
	require.Len(t, logs.AllEntries(), 1, "a persistent failure is logged once, not on every handshake")
	require.Equal(t, logrus.ErrorLevel, logs.LastEntry().Level)

	require.NoError(t, os.WriteFile(keyFile, []byte(keyPEM), 0o600))
	require.Equal(t, "renewed", servedCN(t, pair))
}

func TestReloadingKeyPairKeepsLastValidPairWhenFilesDisappear(t *testing.T) {
	pair, certFile, _, logs := newTestKeyPair(t)
	require.NoError(t, os.Remove(certFile))
	require.Equal(t, "initial", servedCN(t, pair))
	require.Equal(t, "initial", servedCN(t, pair))
	require.Len(t, logs.AllEntries(), 1, "a persistent failure is logged once, not on every handshake")
}

// Same behavior as tls.Config.Certificates: a client certificate the server
// does not accept is not sent.
func TestReloadingKeyPairOnlyPresentsAcceptedClientCertificate(t *testing.T) {
	pair, _, _, _ := newTestKeyPair(t)
	leaf := func() *tls.Certificate { c, _ := pair.GetCertificate(nil); return c }()
	request := &tls.CertificateRequestInfo{
		Version:          tls.VersionTLS13,
		SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
		AcceptableCAs:    [][]byte{leaf.Leaf.RawIssuer},
	}
	cert, err := pair.GetClientCertificate(request)
	require.NoError(t, err)
	require.Same(t, leaf, cert)

	request.AcceptableCAs = [][]byte{[]byte("another CA")}
	cert, err = pair.GetClientCertificate(request)
	require.NoError(t, err)
	require.Empty(t, cert.Certificate)
}
