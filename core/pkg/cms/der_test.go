package cms_test

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/cms"
	"github.com/stretchr/testify/require"
)

func TestContentInfoData(t *testing.T) {
	// openssl cms -data_create -binary -outform DER with input "abc".
	want := []byte{0x30, 0x12, 6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0xd, 1, 7, 1, 0xa0, 5, 4, 3, 'a', 'b', 'c'}
	ci, err := cms.NewData([]byte("abc"))
	require.NoError(t, err)
	der, err := ci.MarshalDER()
	require.NoError(t, err)
	require.Equal(t, want, der)
	parsed, err := cms.ParseContentInfo(want)
	require.NoError(t, err)
	data, err := parsed.Data()
	require.NoError(t, err)
	require.Equal(t, []byte("abc"), data)
	_, err = parsed.SignedData()
	require.Error(t, err)
	for _, bad := range [][]byte{
		nil,
		want[:len(want)-1],
		append(bytes.Clone(want), 0),
		bytes.Replace(want, []byte{0xa0}, []byte{0x80}, 1),
		append([]byte{0x30, 0x14}, append(want[2:], 5, 0)...),
	} {
		_, err := cms.ParseContentInfo(bad)
		require.Error(t, err)
	}
	ci.Content = append(ci.Content, 5, 0)
	_, err = ci.MarshalDER()
	require.Error(t, err)
}

func TestSignedDataDER(t *testing.T) {
	for _, content := range [][]byte{nil, {}, []byte("payload")} {
		sd := cms.SignedData{
			Version:          1,
			EncapContentInfo: cms.EncapsulatedContentInfo{EContentType: cms.OIDData(), EContent: content},
			SignerInfos:      []cms.SignerInfo{},
		}
		raw, err := sd.MarshalDER()
		require.NoError(t, err)
		der, err := (cms.ContentInfo{ContentType: cms.OIDSignedData(), Content: raw}).MarshalDER()
		require.NoError(t, err)
		ci, err := cms.ParseContentInfo(der)
		require.NoError(t, err)
		parsed, err := ci.SignedData()
		require.NoError(t, err)
		require.Equal(t, content, parsed.EncapContentInfo.EContent)
		parsed.Version = 3
		updated, err := parsed.MarshalDER()
		require.NoError(t, err)
		require.NotEqual(t, raw, updated)
		_, err = cms.ParseSignedData(append(raw, 0))
		require.Error(t, err)
	}
}

func TestEnvelopedDataDER(t *testing.T) {
	alg := pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 3}}
	recipient, err := asn1.Marshal(cms.KeyTransRecipientInfo{
		Version: 2, RID: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: []byte{1}},
		KeyEncryptionAlgorithm: alg, EncryptedKey: []byte{2},
	})
	require.NoError(t, err)
	env := cms.EnvelopedData{
		Version:              2,
		RecipientInfos:       []asn1.RawValue{{FullBytes: recipient}},
		EncryptedContentInfo: cms.EncryptedContentInfo{ContentType: cms.OIDData(), ContentEncryptionAlgorithm: alg, EncryptedContent: []byte("ciphertext")},
	}
	raw, err := env.MarshalDER()
	require.NoError(t, err)
	der, err := (cms.ContentInfo{ContentType: cms.OIDEnvelopedData(), Content: raw}).MarshalDER()
	require.NoError(t, err)
	ci, err := cms.ParseContentInfo(der)
	require.NoError(t, err)
	env2, err := ci.EnvelopedData()
	require.NoError(t, err)
	require.Equal(t, env.EncryptedContentInfo.EncryptedContent, env2.EncryptedContentInfo.EncryptedContent)
	require.Equal(t, recipient, env2.RecipientInfos[0].FullBytes)
	_, err = cms.ParseEnvelopedData(append(raw, 0))
	require.Error(t, err)
}

func FuzzCMSDER(f *testing.F) {
	f.Add([]byte{0x30, 0x0f, 6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0xd, 1, 7, 1, 0xa0, 2, 4, 0})
	f.Add([]byte{0x30, 0x0d, 2, 1, 1, 0x31, 0, 0x30, 4, 6, 2, 0x2a, 3, 0x31, 0})
	f.Fuzz(func(t *testing.T, der []byte) {
		if ci, err := cms.ParseContentInfo(der); err == nil {
			out, err := ci.MarshalDER()
			require.NoError(t, err)
			require.Equal(t, der, out)
		}
		if sd, err := cms.ParseSignedData(der); err == nil {
			out, err := sd.MarshalDER()
			require.NoError(t, err)
			require.Equal(t, der, out)
		}
		if env, err := cms.ParseEnvelopedData(der); err == nil {
			out, err := env.MarshalDER()
			require.NoError(t, err)
			require.Equal(t, der, out)
		}
	})
}
