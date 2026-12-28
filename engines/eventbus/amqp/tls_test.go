package amqp

import (
	"crypto/elliptic"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/engines/eventbus/amqp/config"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

// The TLS config outlives the first connection: a reconnection to the broker
// must present the certificate that is on disk at that moment.
func TestAMQPConfigPresentsRenewedClientCertificate(t *testing.T) {
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	received := make(chan string, 1)
	server.TLS = &tls.Config{
		ClientAuth: tls.RequireAnyClientCert,
		VerifyConnection: func(cs tls.ConnectionState) error {
			received <- cs.PeerCertificates[0].Subject.CommonName
			return nil
		},
	}
	server.StartTLS()
	defer server.Close()

	dir := t.TempDir()
	conf := config.AMQPConnection{Protocol: config.AMQPS}
	conf.InsecureSkipVerify = true
	conf.ClientTLSAuth.Enabled = true
	conf.ClientTLSAuth.CertFile = filepath.Join(dir, "tls.crt")
	conf.ClientTLSAuth.KeyFile = filepath.Join(dir, "tls.key")
	writeKeyPair := func(cn string) {
		key, err := helpers.GenerateECDSAKey(elliptic.P256())
		require.NoError(t, err)
		cert, err := helpers.GenerateSelfSignedCertificate(key, cn)
		require.NoError(t, err)
		keyPEM, err := helpers.PrivateKeyToPEM(key)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(conf.ClientTLSAuth.CertFile, []byte(helpers.CertificateToPEM(cert)), 0o600))
		require.NoError(t, os.WriteFile(conf.ClientTLSAuth.KeyFile, []byte(keyPEM), 0o600))
	}

	writeKeyPair("initial")
	amqpConf, err := amqpConfig(conf, "test", logrus.NewEntry(logrus.New()))
	require.NoError(t, err)
	presentedCN := func() string {
		conn, err := tls.Dial("tcp", server.Listener.Addr().String(), amqpConf.Connection.TLSConfig)
		require.NoError(t, err)
		defer conn.Close()
		return <-received
	}
	require.Equal(t, "initial", presentedCN())

	writeKeyPair("renewed")
	require.Equal(t, "renewed", presentedCN())
}
