package cms

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var oidCmKGA = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 32}

// makeCert builds a self-signed certificate for key with the given EKUs and a
// SubjectKeyId derived from cn.
func makeCert(t *testing.T, key crypto.Signer, cn string, ekus []asn1.ObjectIdentifier) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		SerialNumber: big.NewInt(int64(len(cn)) + 1),
		Subject:      pkix.Name{CommonName: cn},
		SubjectKeyId: []byte(cn + "-ski"),
	}
	tmpl.UnknownExtKeyUsage = append(tmpl.UnknownExtKeyUsage, ekus...)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	return c
}

// buildKeyPackage mirrors the CMP KGA layering: an AsymmetricKeyPackage inside a
// KGA-signed SignedData inside an EnvelopedData delivered to the recipient.
func buildKeyPackage(t *testing.T, genKey crypto.Signer, recipCert, kgaCert *x509.Certificate, kgaSigner crypto.Signer, originatorKey *ecdsa.PrivateKey, originatorCert *x509.Certificate) []byte {
	t.Helper()
	akp, err := MarshalAsymmetricKeyPackage(genKey)
	if err != nil {
		t.Fatalf("MarshalAsymmetricKeyPackage: %v", err)
	}
	sd, err := BuildSignedData(SignedDataInput{
		EContentType: OIDKeyPackage(),
		EContent:     akp,
		SignerCert:   kgaCert,
		Signer:       kgaSigner,
	})
	if err != nil {
		t.Fatalf("BuildSignedData: %v", err)
	}
	env, err := BuildEnvelopedData(EnvelopedDataInput{
		Content:        sd,
		ContentType:    OIDSignedData(),
		RecipientCert:  recipCert,
		OriginatorKey:  originatorKey,
		OriginatorCert: originatorCert,
	})
	if err != nil {
		t.Fatalf("BuildEnvelopedData: %v", err)
	}
	return env
}

// openKeyPackage mirrors the client side: open the EnvelopedData, verify the
// SignedData, and parse out the delivered key.
func openKeyPackage(t *testing.T, env []byte, recipient crypto.Signer, extraCerts []*x509.Certificate, kgaCert *x509.Certificate) crypto.Signer {
	t.Helper()
	content, contentType, err := DecryptEnvelopedData(env, recipient, extraCerts)
	if err != nil {
		t.Fatalf("DecryptEnvelopedData: %v", err)
	}
	if !contentType.Equal(OIDSignedData()) {
		t.Fatalf("enveloped content type = %v, want SignedData", contentType)
	}
	roots := x509.NewCertPool()
	roots.AddCert(kgaCert)
	verified, err := VerifySignedData(content, extraCerts, VerifyOptions{Roots: roots, RequiredEKUs: []asn1.ObjectIdentifier{oidCmKGA}})
	if err != nil {
		t.Fatalf("VerifySignedData: %v", err)
	}
	if !verified.EContentType.Equal(OIDKeyPackage()) {
		t.Fatalf("eContentType = %v, want id-ct-KP-aKeyPackage", verified.EContentType)
	}
	key, err := ParseAsymmetricKeyPackage(verified.EContent)
	if err != nil {
		t.Fatalf("ParseAsymmetricKeyPackage: %v", err)
	}
	return key
}

func TestSignedEnveloped_KTRI(t *testing.T) {
	kgaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	kgaCert := makeCert(t, kgaKey, "kga", []asn1.ObjectIdentifier{oidCmKGA})

	recipKey, _ := rsa.GenerateKey(rand.Reader, 2048) // EE keyEncipherment key
	recipCert := makeCert(t, recipKey, "ee-ktri", nil)

	genKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // the delivered key

	env := buildKeyPackage(t, genKey, recipCert, kgaCert, kgaKey, nil, nil)

	// EnvelopedData version 2 with a ktri subjectKeyIdentifier rid.
	var ed EnvelopedData
	if _, err := asn1.Unmarshal(env, &ed); err != nil {
		t.Fatalf("decode EnvelopedData: %v", err)
	}
	if ed.Version != 2 {
		t.Fatalf("EnvelopedData version = %d, want 2", ed.Version)
	}
	var ktri KeyTransRecipientInfo
	if _, err := asn1.Unmarshal(ed.RecipientInfos[0].FullBytes, &ktri); err != nil {
		t.Fatalf("decode ktri: %v", err)
	}
	if ktri.Version != 2 {
		t.Fatalf("ktri version = %d, want 2", ktri.Version)
	}
	if ktri.RID.Class != asn1.ClassContextSpecific || ktri.RID.Tag != 0 {
		t.Fatalf("ktri rid = class %d/tag %d, want context/0 (subjectKeyIdentifier)", ktri.RID.Class, ktri.RID.Tag)
	}
	if !ktri.KeyEncryptionAlgorithm.Algorithm.Equal(oidRSAESOAEP) {
		t.Fatalf("ktri keyEncAlg = %v, want id-RSAES-OAEP", ktri.KeyEncryptionAlgorithm.Algorithm)
	}

	delivered := openKeyPackage(t, env, recipKey, []*x509.Certificate{recipCert, kgaCert}, kgaCert)
	got := delivered.Public().(*ecdsa.PublicKey)
	if !got.Equal(&genKey.PublicKey) {
		t.Fatal("delivered key does not match the generated key")
	}
}

func TestSignedEnveloped_KARI(t *testing.T) {
	kgaKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	kgaCert := makeCert(t, kgaKey, "kga", []asn1.ObjectIdentifier{oidCmKGA})

	origKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // RA originator (extraCerts[0])
	origCert := makeCert(t, origKey, "ra-originator", nil)

	recipKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // EE keyAgreement key
	recipCert := makeCert(t, recipKey, "ee-kari", nil)

	genKey, _ := rsa.GenerateKey(rand.Reader, 2048) // delivered key

	env := buildKeyPackage(t, genKey, recipCert, kgaCert, kgaKey, origKey, origCert)

	// kari alternative is IMPLICIT [1].
	var ed EnvelopedData
	if _, err := asn1.Unmarshal(env, &ed); err != nil {
		t.Fatalf("decode EnvelopedData: %v", err)
	}
	var ri asn1.RawValue
	if _, err := asn1.Unmarshal(ed.RecipientInfos[0].FullBytes, &ri); err != nil {
		t.Fatalf("decode recipientInfo: %v", err)
	}
	if ri.Class != asn1.ClassContextSpecific || ri.Tag != 1 {
		t.Fatalf("recipientInfo = class %d/tag %d, want context/1 (kari)", ri.Class, ri.Tag)
	}

	var kari KeyAgreeRecipientInfo
	_, parseErr := asn1.UnmarshalWithParams(ri.FullBytes, &kari, "tag:1")
	require.NoError(t, parseErr)
	require.Len(t, kari.RecipientEncryptedKeys, 1)
	var ski []byte
	_, err := asn1.Unmarshal(kari.RecipientEncryptedKeys[0].RID.Bytes, &ski)
	require.NoError(t, err)
	require.Equal(t, recipCert.SubjectKeyId, ski)

	// The originator cert is required in extraCerts for ECDH.
	delivered := openKeyPackage(t, env, recipKey, []*x509.Certificate{origCert, kgaCert}, kgaCert)
	got := delivered.Public().(*rsa.PublicKey)
	if !got.Equal(&genKey.PublicKey) {
		t.Fatal("delivered key does not match the generated key")
	}
}

// TestBuildSignedData_SignatureCoversSignedAttrs independently recomputes the
// expected digest and re-verifies the signature exactly as a conformant
// RFC 5652 verifier (e.g. openssl) would — NOT by reusing VerifySignedData or
// any of BuildSignedData's internal helpers — to guard against the signature
// covering the wrong bytes (e.g. encapContentInfo instead of signedAttrs,
// RFC 5652 §5.4).
func TestBuildSignedData_SignatureCoversSignedAttrs(t *testing.T) {
	kgaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	kgaCert := makeCert(t, kgaKey, "kga", []asn1.ObjectIdentifier{oidCmKGA})

	eContent := []byte("independent-verification-content")
	sdDER, err := BuildSignedData(SignedDataInput{
		EContentType: OIDKeyPackage(),
		EContent:     eContent,
		SignerCert:   kgaCert,
		Signer:       kgaKey,
	})
	if err != nil {
		t.Fatalf("BuildSignedData: %v", err)
	}

	var sd SignedData
	if _, err := asn1.Unmarshal(sdDER, &sd); err != nil {
		t.Fatalf("decode SignedData: %v", err)
	}
	if len(sd.SignerInfos) != 1 {
		t.Fatalf("want exactly one SignerInfo, got %d", len(sd.SignerInfos))
	}
	si := sd.SignerInfos[0]

	// signedAttrs must carry contentType + messageDigest(hash of eContent).
	attrs := si.SignedAttrs
	wantDigest := sha256.Sum256(sd.EncapContentInfo.EContent)
	var gotDigest []byte
	for _, a := range attrs {
		if a.Type.Equal(oidMessageDigest) {
			require.Len(t, a.Values, 1)
			_, err := asn1.Unmarshal(a.Values[0].FullBytes, &gotDigest)
			require.NoError(t, err)

		}
	}
	if gotDigest == nil {
		t.Fatal("signedAttrs missing id-messageDigest")
	}
	if !bytes.Equal(gotDigest, wantDigest[:]) {
		t.Fatalf("messageDigest attribute = %x, want sha256(eContent) = %x", gotDigest, wantDigest)
	}

	// RFC 5652 §5.4: the signature covers the DER of signedAttrs RE-TAGGED as a
	// UNIVERSAL SET OF — not the IMPLICIT [0] wire encoding, and NOT
	// encapContentInfo. This is the exact recomputation openssl performs.
	// Read the actual encoded attributes independently of the typed decoder.
	var wire struct {
		Version    int
		Algorithms asn1.RawValue
		Content    asn1.RawValue
		Certs      asn1.RawValue
		Signers    []struct {
			Version         int
			SID             asn1.RawValue
			DigestAlgorithm asn1.RawValue
			Attrs           asn1.RawValue
		} `asn1:"set"`
	}
	_, err = asn1.Unmarshal(sdDER, &wire)
	require.NoError(t, err)
	signedAttrsForSigning := bytes.Clone(wire.Signers[0].Attrs.FullBytes)
	require.Equal(t, byte(0xa0), signedAttrsForSigning[0])
	signedAttrsForSigning[0] = 0x31
	h := sha256.Sum256(signedAttrsForSigning)
	if err := rsa.VerifyPKCS1v15(&kgaKey.PublicKey, crypto.SHA256, h[:], si.Signature); err != nil {
		t.Fatalf("independent signature verification failed (signature does not cover signedAttrs per RFC 5652 §5.4): %v", err)
	}
}

func TestBuildEnvelopedData_RecipientIDOverride(t *testing.T) {
	// The CMP challenge-response override forces an IssuerAndSerialNumber rid
	// with a NULL-DN issuer and a chosen serial, even though the recipient cert
	// has an SKI.
	recipKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	recipCert := makeCert(t, recipKey, "ee", nil)

	nullDN, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true})
	if err != nil {
		t.Fatal(err)
	}
	env, err := BuildEnvelopedData(EnvelopedDataInput{
		Content:             []byte("some-nonce-content-bytes"),
		ContentType:         OIDData(),
		RecipientCert:       recipCert,
		RecipientIDOverride: &IssuerAndSerial{IssuerDER: nullDN, Serial: big.NewInt(0)},
	})
	if err != nil {
		t.Fatalf("BuildEnvelopedData: %v", err)
	}
	var ed EnvelopedData
	if _, err := asn1.Unmarshal(env, &ed); err != nil {
		t.Fatalf("decode EnvelopedData: %v", err)
	}
	require.Zero(t, ed.Version)
	var ktri KeyTransRecipientInfo
	if _, err := asn1.Unmarshal(ed.RecipientInfos[0].FullBytes, &ktri); err != nil {
		t.Fatalf("decode ktri: %v", err)
	}
	if ktri.Version != 0 {
		t.Fatalf("ktri version = %d, want 0 (IssuerAndSerialNumber)", ktri.Version)
	}
	if ktri.RID.Tag != asn1.TagSequence {
		t.Fatalf("ktri rid tag = %d, want SEQUENCE (IssuerAndSerialNumber)", ktri.RID.Tag)
	}
	// Round-trips back to the same content.
	content, _, err := DecryptEnvelopedData(env, recipKey, nil)
	if err != nil {
		t.Fatalf("DecryptEnvelopedData: %v", err)
	}
	if string(content) != "some-nonce-content-bytes" {
		t.Fatalf("recovered content = %q", content)
	}
}

func TestVerifySignedDataChecks(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	cert := makeCert(t, key, "signer", nil)
	input := SignedDataInput{EContentType: OIDData(), EContent: []byte("hello"), SignerCert: cert, Signer: key}
	der, err := BuildSignedData(input)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	_, err = VerifySignedData(der, nil, VerifyOptions{Roots: roots})
	require.Error(t, err)
	roots.AddCert(cert)
	_, err = VerifySignedData(der, nil, VerifyOptions{Roots: roots})
	require.NoError(t, err)
	_, err = VerifySignedData(der, nil, VerifyOptions{Roots: roots, RequiredEKUs: []asn1.ObjectIdentifier{oidCmKGA}})
	require.ErrorContains(t, err, "lacks required extended key usage")
	tampered := bytes.Replace(der, input.EContent, []byte("other"), 1)
	_, err = VerifySignedData(tampered, nil, VerifyOptions{Roots: roots})
	require.Error(t, err)
	input.Signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, err = BuildSignedData(input)
	require.Error(t, err, "mismatched signer")
}

func TestVerifySignedDataRequiresTrustDecision(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	attackerCert := makeCert(t, key, "attacker", []asn1.ObjectIdentifier{oidCmKGA})
	der, err := BuildSignedData(SignedDataInput{EContentType: OIDData(), EContent: []byte("hello"), SignerCert: attackerCert, Signer: key})
	require.NoError(t, err)

	_, err = VerifySignedData(der, nil, VerifyOptions{RequiredEKUs: []asn1.ObjectIdentifier{oidCmKGA}})
	require.ErrorContains(t, err, "Roots is required")

	_, err = VerifySignedData(der, nil, VerifyOptions{InsecureSkipChainVerify: true})
	require.NoError(t, err)

	roots := x509.NewCertPool()
	roots.AddCert(attackerCert)
	_, err = VerifySignedData(der, nil, VerifyOptions{Roots: roots, InsecureSkipChainVerify: true})
	require.ErrorContains(t, err, "mutually exclusive")
}

func TestSignedEmptyContent(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	cert := makeCert(t, key, "signer", nil)
	der, err := BuildSignedData(SignedDataInput{EContentType: OIDData(), EContent: []byte{}, SignerCert: cert, Signer: key})
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	verified, err := VerifySignedData(der, nil, VerifyOptions{Roots: roots})
	require.NoError(t, err)
	require.Equal(t, []byte{}, verified.EContent)
}

func TestVerifySignedDataStandardEKU(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	codeSigning := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 3}
	cert := makeCert(t, key, "code", []asn1.ObjectIdentifier{codeSigning})
	der, err := BuildSignedData(SignedDataInput{EContentType: OIDData(), EContent: []byte("code"), SignerCert: cert, Signer: key})
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	_, err = VerifySignedData(der, nil, VerifyOptions{Roots: roots, RequiredEKUs: []asn1.ObjectIdentifier{codeSigning}})
	require.NoError(t, err)
}

func TestRejectInvalidSignatureAndAttributes(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	cert := makeCert(t, key, "signer", nil)
	der, err := BuildSignedData(SignedDataInput{EContentType: OIDData(), EContent: []byte("hello"), SignerCert: cert, Signer: key})
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	for _, change := range []func(*SignerInfo){
		func(si *SignerInfo) { si.Signature[0] ^= 1 },
		func(si *SignerInfo) { si.SignedAttrs = append(si.SignedAttrs, si.SignedAttrs[0]) },
		func(si *SignerInfo) { si.SignedAttrs = nil },
		func(si *SignerInfo) { si.DigestAlgorithm.Algorithm = OIDData() },
	} {
		sd, err := ParseSignedData(bytes.Clone(der))
		require.NoError(t, err)
		change(&sd.SignerInfos[0])
		invalid, err := sd.MarshalDER()
		require.NoError(t, err)
		_, err = VerifySignedData(invalid, nil, VerifyOptions{Roots: roots})
		require.Error(t, err)
	}
}

func TestDecryptEnvelopedDataRejectsInvalidInput(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	orig, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	originator := makeCert(t, orig, "originator", nil)
	input := EnvelopedDataInput{ContentType: OIDData(), Content: []byte("hello"), RecipientCert: makeCert(t, key, "recipient", nil), OriginatorKey: orig, OriginatorCert: originator}
	der, err := BuildEnvelopedData(input)
	require.NoError(t, err)
	_, _, err = DecryptEnvelopedData(der, key, nil)
	require.Error(t, err)
	_, _, err = DecryptEnvelopedData(der, orig, []*x509.Certificate{originator})
	require.Error(t, err)
	env, err := ParseEnvelopedData(der)
	require.NoError(t, err)
	env.EncryptedContentInfo.EncryptedContent = []byte{0}
	short, err := env.MarshalDER()
	require.NoError(t, err)
	_, _, err = DecryptEnvelopedData(short, key, []*x509.Certificate{nil, originator})
	require.Error(t, err)
	input.OriginatorKey = key
	_, err = BuildEnvelopedData(input)
	require.Error(t, err)
}

// RFC 4055 §4.1: decryption MUST accept an explicit id-pSpecified with an
// empty P as well as an absent pSourceFunc.
func TestDecryptKTRIExplicitPSourceFunc(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := BuildEnvelopedData(EnvelopedDataInput{ContentType: OIDData(), Content: []byte("hello"), RecipientCert: makeCert(t, key, "recipient", nil)})
	require.NoError(t, err)
	withPSource := func(p []byte) []byte {
		env, err := ParseEnvelopedData(der)
		require.NoError(t, err)
		var ktri KeyTransRecipientInfo
		_, err = asn1.Unmarshal(env.RecipientInfos[0].FullBytes, &ktri)
		require.NoError(t, err)
		var params rsaesOAEPParams
		_, err = asn1.Unmarshal(ktri.KeyEncryptionAlgorithm.Parameters.FullBytes, &params)
		require.NoError(t, err)
		pValue, err := asn1.Marshal(p)
		require.NoError(t, err)
		paramsDER, err := asn1.Marshal(struct {
			HashFunc    pkix.AlgorithmIdentifier `asn1:"explicit,tag:0"`
			MaskGenFunc pkix.AlgorithmIdentifier `asn1:"explicit,tag:1"`
			PSourceFunc pkix.AlgorithmIdentifier `asn1:"explicit,tag:2"`
		}{params.HashFunc, params.MaskGenFunc, pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 9}, Parameters: asn1.RawValue{FullBytes: pValue}}})
		require.NoError(t, err)
		ktri.KeyEncryptionAlgorithm.Parameters = asn1.RawValue{FullBytes: paramsDER}
		ktriDER, err := asn1.Marshal(ktri)
		require.NoError(t, err)
		env.RecipientInfos[0] = asn1.RawValue{FullBytes: ktriDER}
		out, err := env.MarshalDER()
		require.NoError(t, err)
		return out
	}

	content, _, err := DecryptEnvelopedData(withPSource([]byte{}), key, nil)
	require.NoError(t, err)
	require.Equal(t, []byte("hello"), content)

	_, _, err = DecryptEnvelopedData(withPSource([]byte("label")), key, nil)
	require.ErrorContains(t, err, "pSourceFunc")
}

func TestAsymmetricKeyPackageErrorsKeepCause(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	pkg, err := MarshalAsymmetricKeyPackage(key)
	require.NoError(t, err)
	_, err = ParseAsymmetricKeyPackage(pkg[:len(pkg)-1])
	var syntaxErr asn1.SyntaxError
	require.ErrorAs(t, err, &syntaxErr)

	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	idECPublicKey := []byte{0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01}
	unknown := bytes.Replace(pkcs8, idECPublicKey, []byte{0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x7f}, 1)
	v1, err := asn1.Marshal([]asn1.RawValue{{FullBytes: unknown}})
	require.NoError(t, err)
	_, err = ParseAsymmetricKeyPackage(v1)
	require.ErrorContains(t, err, "unknown algorithm")
}

func TestAsymmetricKeyPackage(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	v1, err := asn1.Marshal([]asn1.RawValue{{FullBytes: pkcs8}})
	require.NoError(t, err)
	got, err := ParseAsymmetricKeyPackage(v1)
	require.NoError(t, err)
	require.True(t, key.PublicKey.Equal(got.Public()))

	v2, err := MarshalAsymmetricKeyPackage(key)
	require.NoError(t, err)
	v2[len(v2)-1] ^= 1
	_, err = ParseAsymmetricKeyPackage(v2)
	require.Error(t, err, "public key differs from the private key")
}

func TestKeyWrapRFC3394(t *testing.T) {
	// RFC 3394 §4.6, 256-bit key data and 256-bit KEK.
	kek, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	require.NoError(t, err)
	plain, err := hex.DecodeString("00112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f")
	require.NoError(t, err)
	want, err := hex.DecodeString("28c9f404c4b810f4cbccb35cfb87f8263f5786e2d80ed326cbc7f0e71a99f43bfb988b9b7a02dd21")
	require.NoError(t, err)
	wrapped, err := aesKeyWrap(kek, plain)
	require.NoError(t, err)
	require.Equal(t, want, wrapped)
	decoded, err := aesKeyUnwrap(kek, want)
	require.NoError(t, err)
	require.Equal(t, plain, decoded)
}
