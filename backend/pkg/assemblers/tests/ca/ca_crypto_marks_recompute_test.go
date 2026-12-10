package ca

import (
	"context"
	"crypto/elliptic"
	"crypto/x509"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/assemblers/tests"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/stretchr/testify/require"
)

func notCompliant(metadata map[string]any) bool {
	m, _ := metadata[models.CryptoMarkSystemCompliantKey].(map[string]any)
	return m["compliant"] == false
}

// A CA that starts against a stricter policy than the last one recomputes the marks of its certificates and CAs.
func TestRecomputeMarksCertificatesAfterAPolicyChange(t *testing.T) {
	server, err := tests.TestServiceBuilder{}.WithDatabase("ca", "kms").Build(t)
	require.NoError(t, err)
	ctx := context.Background()
	ca, err := newPolicyCA(t, server.CA.HttpCASDK, x509.ECDSA, 256, nil)
	require.NoError(t, err)
	cert, err := server.CA.HttpCASDK.SignCertificate(ctx, services.SignCertificateInput{CAID: ca.ID, CertRequest: ecCSR(t, elliptic.P256())})
	require.NoError(t, err)
	require.False(t, notCompliant(cert.Metadata))

	engines := *server.CryptoEngines
	engines.Policy = strictCryptoPolicy()
	kms, err := tests.BuildKMSTestServer(server.Storage, &engines, server.EventBus, false, false)
	require.NoError(t, err)
	caSrv, err := tests.BuildCATestServer(server.Storage, server.EventBus, false, false, *kms)
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		c, err := caSrv.Service.GetCertificateBySerialNumber(ctx, services.GetCertificatesBySerialNumberInput{SerialNumber: cert.SerialNumber})
		if err != nil || !notCompliant(c.Metadata) {
			return false
		}
		got, err := caSrv.Service.GetCAByID(ctx, services.GetCAByIDInput{CAID: ca.ID})
		return err == nil && notCompliant(got.Metadata) && notCompliant(got.Certificate.Metadata)
	}, 30*time.Second, 250*time.Millisecond)
}
