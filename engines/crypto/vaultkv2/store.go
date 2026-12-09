package vaultkv2

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/hashicorp/vault/api"
	"github.com/lamassuiot/lamassuiot/v4/engines/crypto/softkeys"
)

// ErrInvalidName is returned for a name or reference that is not a single segment of a secret path.
var ErrInvalidName = errors.New("invalid secret name")

// kvStore is the softkeys.SecretStore of the engine: one KV v2 secret per key, directly under the mount, holding
// {"key": base64(PEM)} as the engine always has (N1 D5).
type kvStore struct {
	kv        *api.KVv2
	mountPath string
}

var _ softkeys.SecretStore = (*kvStore)(nil)

// Put writes with check-and-set 0, so Vault refuses a path that already has a version, deleted or not.
func (s *kvStore) Put(ctx context.Context, name string, pem []byte) (string, error) {
	if err := checkName(name); err != nil {
		return "", err
	}
	data := map[string]any{"key": base64.StdEncoding.EncodeToString(pem)}
	if _, err := s.kv.Put(ctx, name, data, api.WithCheckAndSet(0)); err != nil {
		return "", fmt.Errorf("could not write secret %s (an existing secret is never overwritten): %w", name, err)
	}
	return name, nil
}

// Get returns the PEM of the latest version. A path with no secret, or whose latest version is deleted, is not found.
func (s *kvStore) Get(ctx context.Context, ref string) ([]byte, error) {
	if err := checkName(ref); err != nil {
		return nil, err
	}
	secret, err := s.kv.Get(ctx, ref)
	if errors.Is(err, api.ErrSecretNotFound) || (err == nil && secret.Data == nil) {
		return nil, fmt.Errorf("secret %s: %w", ref, softkeys.ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("could not read secret %s: %w", ref, err)
	}

	b64, ok := secret.Data["key"].(string)
	if !ok {
		return nil, fmt.Errorf("secret %s has no 'key' string field", ref)
	}
	pem, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("secret %s: 'key' is not base64: %w", ref, err)
	}
	return pem, nil
}

// Delete removes the metadata of ref and, with it, every version (N1 D6). Vault answers success when there is
// nothing at ref, so a repeated Delete succeeds too. A 404 means the mount itself is gone (moved or remounted), not the
// secret: the material may live on elsewhere, so it is an error, never ErrNotFound (N1 D13).
func (s *kvStore) Delete(ctx context.Context, ref string) error {
	if err := checkName(ref); err != nil {
		return err
	}
	err := s.kv.DeleteMetadata(ctx, ref)
	var respErr *api.ResponseError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &respErr) && respErr.StatusCode == http.StatusForbidden:
		return fmt.Errorf("could not destroy secret %s: the Vault policy must grant delete on %s/metadata/*: %w", ref, s.mountPath, err)
	default:
		return fmt.Errorf("could not destroy secret %s: %w", ref, err)
	}
}

// checkName accepts one segment of a secret path, so a reference never reaches another path of the mount (or, through
// "..", another mount).
func checkName(name string) error {
	if name == "" || name == "." || name == ".." || strings.Contains(name, "/") {
		return fmt.Errorf("%w: %q", ErrInvalidName, name)
	}
	return nil
}
