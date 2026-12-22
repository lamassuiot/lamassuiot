package helpers

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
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

func TestGetSubjectKeyIDDerivesPublicKeyDigest(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)
	cert := &x509.Certificate{PublicKey: &key.PublicKey}
	got, err := GetSubjectKeyID(context.Background(), logrus.NewEntry(logrus.New()), cert)
	require.NoError(t, err)
	require.Len(t, got, 64)

	cert = &x509.Certificate{PublicKey: struct{}{}}
	_, err = GetSubjectKeyID(context.Background(), logrus.NewEntry(logrus.New()), cert)
	require.Error(t, err)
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
