package helpers

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"math/big"
	"testing"

	core "github.com/lamassuiot/lamassuiot/v4/core"
	"github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/require"
)

func TestFormatHexWithColons(t *testing.T) {
	require.Equal(t, "00:AB:FF", FormatHexWithColons([]byte{0, 0xab, 0xff}))
	require.Equal(t, "", FormatHexWithColons(nil))
}

func TestGetSubjectKeyIDUsesCertificateSKI(t *testing.T) {
	cert := &x509.Certificate{SubjectKeyId: []byte{0x01, 0xab}}
	got, err := GetSubjectKeyID(context.Background(), logrus.NewEntry(logrus.New()), cert)
	require.NoError(t, err)
	require.Equal(t, "01ab", got)
}

// The derived SKI is stored in the database, so its value must not change:
// the hex-encoded SHA-256 digest of the PKIX-encoded public key.
func TestGetSubjectKeyIDDerivesPublicKeyDigest(t *testing.T) {
	cert := &x509.Certificate{PublicKey: &rsa.PublicKey{N: big.NewInt(12345), E: 65537}}
	got, err := GetSubjectKeyID(context.Background(), logrus.NewEntry(logrus.New()), cert)
	require.NoError(t, err)
	require.Equal(t, "ea9584789615e826a85b31d9b6e8a9af1a9ebb0cc3f4ee885b4910387b4556fa", got)
}

func TestGetSubjectKeyIDRejectsUnencodablePublicKey(t *testing.T) {
	for name, pub := range map[string]any{"unsupported type": struct{}{}, "nil": nil} {
		t.Run(name, func(t *testing.T) {
			got, err := GetSubjectKeyID(context.Background(), logrus.NewEntry(logrus.New()), &x509.Certificate{PublicKey: pub})
			require.Error(t, err)
			require.Empty(t, got)
		})
	}
}

func TestGetSubjectKeyIDLogsFailureWithRequestFields(t *testing.T) {
	logger, hook := logtest.NewNullLogger()
	ctx := context.WithValue(context.Background(), core.LamassuContextKeySource, "service/ca")
	cert := &x509.Certificate{PublicKey: struct{}{}}

	_, err := GetSubjectKeyID(ctx, logrus.NewEntry(logger), cert)

	require.Error(t, err)
	entry := hook.LastEntry()
	require.NotNil(t, entry)
	require.Equal(t, logrus.ErrorLevel, entry.Level)
	require.Equal(t, "service/ca", entry.Data["src"])
}
