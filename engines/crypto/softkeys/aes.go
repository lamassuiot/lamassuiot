package softkeys

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/cryptoengines"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/cryptopolicy"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/engines/crypto/software"
)

// aesLengths are the AES key lengths every secret store holds (C4).
var aesLengths = []int{128, 192, 256}

// EngineCapabilities is what an engine over a SecretStore can do: its signing keys, as it declares them, and AES.
func EngineCapabilities(info models.CryptoEngineInfo) cryptoengines.Capabilities {
	caps := cryptoengines.SigningCapabilities(info)
	caps.Items = append(caps.Items, cryptoengines.SymmetricCapabilities(aesLengths).Items...)
	return caps
}

const aesRecordVersion = 1

// aesRecord is how an AES key is kept in a secret store (C4 D5): the bytes handed to SecretStore.Put. Keys stored
// before C4 are PEM, so the first byte tells the formats apart.
type aesRecord struct {
	Version    int    `json:"version"`
	ObjectType string `json:"object_type"`
	Algorithm  string `json:"algorithm"`
	Length     int    `json:"length"`
	Key        []byte `json:"key"`
}

func isRecord(stored []byte) bool { return bytes.HasPrefix(bytes.TrimSpace(stored), []byte("{")) }

func (b *Backend) generateAES(ctx context.Context, spec cryptoengines.GenerateSpec) (cryptoengines.KeyHandle, error) {
	if spec.Algorithm != kmip.AES || !b.caps.Supports(kmip.OpCreate, kmip.AES, spec.Length) {
		return nil, ErrUnsupported
	}
	key := make([]byte, spec.Length/8)
	if _, err := io.ReadFull(software.NewLamassuEntropy(ctx), key); err != nil {
		return nil, fmt.Errorf("could not generate key %s: %w", spec.ID, err)
	}
	record, err := json.Marshal(aesRecord{Version: aesRecordVersion, ObjectType: kmip.SymmetricKey.String(),
		Algorithm: kmip.AES.String(), Length: spec.Length, Key: key})
	if err != nil {
		clear(key)
		return nil, err
	}
	// record is not zeroed: a store may keep the slice it is given (the store owns it after Put)
	ref, err := b.store.Put(ctx, spec.ID, record)
	if err != nil {
		clear(key)
		return nil, fmt.Errorf("could not store key %s: %w", spec.ID, err)
	}
	return &aesHandle{
		ref: cryptoengines.KeyRef{ID: spec.ID, EngineKeyID: ref, ObjectType: kmip.SymmetricKey, Algorithm: kmip.AES, Length: spec.Length},
		key: key,
	}, nil
}

// parseAESRecord returns the key bytes of a stored record, which must describe the key ref names.
func parseAESRecord(stored []byte, ref cryptoengines.KeyRef) ([]byte, error) {
	if !isRecord(stored) {
		return nil, errors.New("not a symmetric key record")
	}
	var rec aesRecord
	dec := json.NewDecoder(bytes.NewReader(stored))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		return nil, errors.New("malformed symmetric key record")
	}
	switch {
	case rec.Version != aesRecordVersion:
		return nil, fmt.Errorf("unknown symmetric key record version %d", rec.Version)
	case rec.ObjectType != ref.ObjectType.String() || rec.Algorithm != ref.Algorithm.String() || rec.Length != ref.Length:
		clear(rec.Key)
		return nil, errors.New("the stored key is not the key the reference names")
	case len(rec.Key)*8 != rec.Length:
		clear(rec.Key)
		return nil, errors.New("the stored key does not have its length")
	}
	return rec.Key, nil
}

// aesHandle is an AES key loaded from a store for one request. Close zeroes the key bytes.
type aesHandle struct {
	ref cryptoengines.KeyRef
	key []byte
}

var _ cryptoengines.SymmetricCipher = (*aesHandle)(nil)

func (h *aesHandle) Ref() cryptoengines.KeyRef { return h.ref }

func (h *aesHandle) Close() error {
	clear(h.key)
	return nil
}

func (h *aesHandle) Encrypt(_ context.Context, p cryptopolicy.Params, plaintext, aad []byte) (cryptoengines.CipherOut, error) {
	block, err := aes.NewCipher(h.key)
	if err != nil {
		return cryptoengines.CipherOut{}, err
	}
	if p.Mode != kmip.ModeGCM && len(aad) > 0 {
		return cryptoengines.CipherOut{}, fmt.Errorf("%w: additional data needs GCM", cryptoengines.ErrModeNotSupported)
	}
	switch p.Mode {
	case kmip.ModeGCM:
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return cryptoengines.CipherOut{}, err
		}
		iv := make([]byte, gcm.NonceSize())
		if _, err := rand.Read(iv); err != nil {
			return cryptoengines.CipherOut{}, err
		}
		sealed := gcm.Seal(nil, iv, plaintext, aad)
		cut := len(sealed) - gcm.Overhead()
		return cryptoengines.CipherOut{Ciphertext: sealed[:cut], IV: iv, Tag: sealed[cut:]}, nil
	case kmip.ModeCBC, kmip.ModeECB:
		data, err := pad(plaintext, p.Padding)
		if err != nil {
			return cryptoengines.CipherOut{}, err
		}
		if p.Mode == kmip.ModeECB {
			ecb(block, data, block.Encrypt)
			return cryptoengines.CipherOut{Ciphertext: data}, nil
		}
		iv := p.IV
		if iv == nil {
			iv = make([]byte, aes.BlockSize)
			if _, err := rand.Read(iv); err != nil {
				return cryptoengines.CipherOut{}, err
			}
		}
		if len(iv) != aes.BlockSize {
			return cryptoengines.CipherOut{}, cryptoengines.ErrDataLength
		}
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(data, data)
		return cryptoengines.CipherOut{Ciphertext: data, IV: iv}, nil
	}
	return cryptoengines.CipherOut{}, cryptoengines.ErrModeNotSupported
}

func (h *aesHandle) Decrypt(_ context.Context, p cryptopolicy.Params, in cryptoengines.CipherOut, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(h.key)
	if err != nil {
		return nil, err
	}
	if p.Mode != kmip.ModeGCM && len(aad) > 0 {
		return nil, fmt.Errorf("%w: additional data needs GCM", cryptoengines.ErrModeNotSupported)
	}
	switch p.Mode {
	case kmip.ModeGCM:
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		if len(in.IV) != gcm.NonceSize() || len(in.Tag) != gcm.Overhead() {
			return nil, cryptoengines.ErrAuthentication
		}
		sealed := append(append(make([]byte, 0, len(in.Ciphertext)+len(in.Tag)), in.Ciphertext...), in.Tag...)
		plain, err := gcm.Open(nil, in.IV, sealed, aad)
		if err != nil {
			return nil, cryptoengines.ErrAuthentication
		}
		return plain, nil
	case kmip.ModeCBC, kmip.ModeECB:
		if len(in.Ciphertext)%aes.BlockSize != 0 || (p.Padding == kmip.PaddingPKCS5 && len(in.Ciphertext) == 0) {
			return nil, cryptoengines.ErrDataLength
		}
		data := bytes.Clone(in.Ciphertext)
		if p.Mode == kmip.ModeECB {
			ecb(block, data, block.Decrypt)
		} else {
			if len(in.IV) != aes.BlockSize {
				return nil, cryptoengines.ErrDataLength
			}
			cipher.NewCBCDecrypter(block, in.IV).CryptBlocks(data, data)
		}
		if p.Padding != kmip.PaddingPKCS5 {
			return data, nil
		}
		plain, ok := unpadPKCS5(data)
		if !ok {
			return nil, cryptoengines.ErrAuthentication
		}
		return plain, nil
	}
	return nil, cryptoengines.ErrModeNotSupported
}

// ecb runs fn (the block cipher's Encrypt or Decrypt) on each block of data, in place. Go has no ECB mode.
func ecb(block cipher.Block, data []byte, fn func(dst, src []byte)) {
	for i := 0; i < len(data); i += block.BlockSize() {
		fn(data[i:i+block.BlockSize()], data[i:i+block.BlockSize()])
	}
}

// pad returns a copy of data padded with PKCS5 (PKCS#7 on 16-byte blocks), or data unchanged with padding None, which
// must then be whole blocks.
func pad(data []byte, padding kmip.PaddingMethod) ([]byte, error) {
	switch padding {
	case kmip.PaddingNone:
		if len(data)%aes.BlockSize != 0 {
			return nil, cryptoengines.ErrDataLength
		}
		return bytes.Clone(data), nil
	case kmip.PaddingPKCS5:
		n := aes.BlockSize - len(data)%aes.BlockSize
		return append(bytes.Clone(data), bytes.Repeat([]byte{byte(n)}, n)...), nil
	}
	return nil, cryptoengines.ErrModeNotSupported
}

// unpadPKCS5 strips PKCS5 padding, checking the last block in constant time.
func unpadPKCS5(data []byte) ([]byte, bool) {
	n := len(data)
	if n == 0 || n%aes.BlockSize != 0 {
		return nil, false
	}
	padLen := int(data[n-1])
	good := subtle.ConstantTimeLessOrEq(1, padLen) & subtle.ConstantTimeLessOrEq(padLen, aes.BlockSize)
	for i := 0; i < aes.BlockSize; i++ {
		inPad := subtle.ConstantTimeLessOrEq(i+1, padLen)
		match := subtle.ConstantTimeByteEq(data[n-1-i], byte(padLen))
		good &= subtle.ConstantTimeSelect(inPad, match, 1)
	}
	if good != 1 {
		return nil, false
	}
	return data[:n-padLen], true
}
