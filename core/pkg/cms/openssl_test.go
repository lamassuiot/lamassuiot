package cms

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOpenSSLInterop(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not installed")
	}
	dir := t.TempDir()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	cert := makeCert(t, key, "recipient", nil)
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	require.NoError(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0600))
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0600))
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	payload := []byte("CMS\x00\n\xff")
	run := func(t *testing.T, input []byte, args ...string) []byte {
		t.Helper()
		cmd := exec.Command(openssl, append([]string{"cms", "-binary"}, args...)...)
		cmd.Stdin = bytes.NewReader(input)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		require.NoError(t, err, "%s", stderr.String())
		return out
	}
	t.Run("Go to OpenSSL", func(t *testing.T) {
		signed, err := BuildSignedData(SignedDataInput{EContentType: OIDData(), EContent: payload, SignerCert: cert, Signer: key})
		require.NoError(t, err)
		der, err := (ContentInfo{ContentType: OIDSignedData(), Content: signed}).MarshalDER()
		require.NoError(t, err)
		require.Equal(t, payload, run(t, der, "-verify", "-inform", "DER", "-CAfile", certPath))

		env, err := BuildEnvelopedData(EnvelopedDataInput{ContentType: OIDData(), Content: payload, RecipientCert: cert})
		require.NoError(t, err)
		der, err = (ContentInfo{ContentType: OIDEnvelopedData(), Content: env}).MarshalDER()
		require.NoError(t, err)
		require.Equal(t, payload, run(t, der, "-decrypt", "-inform", "DER", "-recip", certPath, "-inkey", keyPath))
	})
	// RFC 9483 §4.1.6.2 requires a static originator identified by its SKI.
	// OpenSSL only encrypts with an ephemeral originator key, so kari is
	// checked in the Go to OpenSSL direction: OpenSSL derives the KEK itself.
	t.Run("Go to OpenSSL kari", func(t *testing.T) {
		// LibreSSL and older OpenSSL builds lack -originator.
		help, _ := exec.Command(openssl, "cms", "-help").CombinedOutput()
		if !bytes.Contains(help, []byte("-originator")) {
			t.Skip("openssl cms does not support -originator")
		}
		writeECKey := func(name string, key *ecdsa.PrivateKey, cert *x509.Certificate) (string, string) {
			der, err := x509.MarshalPKCS8PrivateKey(key)
			require.NoError(t, err)
			certFile, keyFile := filepath.Join(dir, name+"-cert.pem"), filepath.Join(dir, name+"-key.pem")
			require.NoError(t, os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0600))
			require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600))
			return certFile, keyFile
		}
		recipKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		recipCert := makeCert(t, recipKey, "ee-kari", nil)
		origKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		origCert := makeCert(t, origKey, "ra-originator", nil)
		recipCertPath, recipKeyPath := writeECKey("recipient", recipKey, recipCert)
		origCertPath, _ := writeECKey("originator", origKey, origCert)

		env, err := BuildEnvelopedData(EnvelopedDataInput{ContentType: OIDData(), Content: payload, RecipientCert: recipCert, OriginatorKey: origKey, OriginatorCert: origCert})
		require.NoError(t, err)
		der, err := (ContentInfo{ContentType: OIDEnvelopedData(), Content: env}).MarshalDER()
		require.NoError(t, err)
		require.Equal(t, payload, run(t, der, "-decrypt", "-inform", "DER", "-recip", recipCertPath, "-inkey", recipKeyPath, "-originator", origCertPath))
	})
	t.Run("OpenSSL to Go signed", func(t *testing.T) {
		der := run(t, payload, "-sign", "-nodetach", "-md", "sha256", "-signer", certPath, "-inkey", keyPath, "-outform", "DER")
		ci, err := ParseContentInfo(der)
		require.NoError(t, err)
		sd, err := ci.SignedData()
		require.NoError(t, err)
		raw, err := sd.MarshalDER()
		require.NoError(t, err)
		require.Equal(t, ci.Content, raw)
		verified, err := VerifySignedData(raw, nil, VerifyOptions{Roots: roots})
		require.NoError(t, err)
		require.Equal(t, payload, verified.EContent)
	})
	t.Run("OpenSSL to Go enveloped", func(t *testing.T) {
		der := run(t, payload, "-encrypt", "-outform", "DER", "-aes-256-cbc", "-recip", certPath, "-keyopt", "rsa_padding_mode:oaep", "-keyopt", "rsa_oaep_md:sha256", "-keyopt", "rsa_mgf1_md:sha256")
		ci, err := ParseContentInfo(der)
		require.NoError(t, err)
		env, err := ci.EnvelopedData()
		require.NoError(t, err)
		raw, err := env.MarshalDER()
		require.NoError(t, err)
		require.Equal(t, ci.Content, raw)
		data, typ, err := DecryptEnvelopedData(raw, key, nil)
		require.NoError(t, err)
		require.Equal(t, OIDData(), typ)
		require.Equal(t, payload, data)
	})
}
