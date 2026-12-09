package azure

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
	"github.com/lamassuiot/lamassuiot/v4/engines/crypto/softkeys"
	"github.com/sirupsen/logrus"
)

// ErrInvalidSecretName is returned for a name or reference that is not a Key Vault secret name.
var ErrInvalidSecretName = errors.New("invalid Key Vault secret name")

// secretNameRE is the Key Vault rule for secret names. Keeping references to it also keeps them to one segment of the
// request path.
var secretNameRE = regexp.MustCompile(`^[0-9a-zA-Z-]{1,127}$`)

// secretsClient is the part of the Key Vault secrets client the store uses.
type secretsClient interface {
	GetSecret(ctx context.Context, name string, version string, options *azsecrets.GetSecretOptions) (azsecrets.GetSecretResponse, error)
	SetSecret(ctx context.Context, name string, parameters azsecrets.SetSecretParameters, options *azsecrets.SetSecretOptions) (azsecrets.SetSecretResponse, error)
	DeleteSecret(ctx context.Context, name string, options *azsecrets.DeleteSecretOptions) (azsecrets.DeleteSecretResponse, error)
	GetDeletedSecret(ctx context.Context, name string, options *azsecrets.GetDeletedSecretOptions) (azsecrets.GetDeletedSecretResponse, error)
	PurgeDeletedSecret(ctx context.Context, name string, options *azsecrets.PurgeDeletedSecretOptions) (azsecrets.PurgeDeletedSecretResponse, error)
}

// kvSecretsStore is the softkeys.SecretStore of the engine: one secret per key, named after the key, holding
// {"key": base64(PEM)} as the engine always has (N1 D5). The reference is the secret name.
type kvSecretsStore struct {
	cli    secretsClient
	logger *logrus.Entry
	// wait bounds how long Delete waits for Key Vault to finish a deletion before purging; poll is the first interval
	// between checks, doubled up to one second.
	wait time.Duration
	poll time.Duration
}

var _ softkeys.SecretStore = (*kvSecretsStore)(nil)

func newKVSecretsStore(cli secretsClient, logger *logrus.Entry) *kvSecretsStore {
	return &kvSecretsStore{cli: cli, logger: logger, wait: 30 * time.Second, poll: 100 * time.Millisecond}
}

// Put stores pem under name. SetSecret on a taken name adds a version instead of failing, so Put first checks that
// the name is neither active nor deleted. The id is a fresh UUID and the KMS is the only writer, so nothing else takes
// the name between the check and the write.
func (s *kvSecretsStore) Put(ctx context.Context, name string, pem []byte) (string, error) {
	if err := checkSecretName(name); err != nil {
		return "", err
	}
	if _, err := s.cli.GetSecret(ctx, name, "", nil); !isNotFound(err) {
		return "", takenOr(name, err)
	}
	if _, err := s.cli.GetDeletedSecret(ctx, name, nil); !isNotFound(err) {
		return "", takenOr(name, err)
	}

	value, err := json.Marshal(map[string]string{"key": base64.StdEncoding.EncodeToString(pem)})
	if err != nil {
		return "", err
	}
	v := string(value)
	if _, err := s.cli.SetSecret(ctx, name, azsecrets.SetSecretParameters{Value: &v}, nil); err != nil {
		return "", fmt.Errorf("could not create secret %s: %w", name, err)
	}
	return name, nil
}

// Get returns the PEM of the current version. A deleted secret is not found.
func (s *kvSecretsStore) Get(ctx context.Context, ref string) ([]byte, error) {
	if err := checkSecretName(ref); err != nil {
		return nil, err
	}
	out, err := s.cli.GetSecret(ctx, ref, "", nil)
	if isNotFound(err) {
		return nil, fmt.Errorf("secret %s: %w", ref, softkeys.ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("could not read secret %s: %w", ref, err)
	}
	if out.Value == nil {
		return nil, fmt.Errorf("secret %s has no value", ref)
	}

	var data map[string]string
	if err := json.Unmarshal([]byte(*out.Value), &data); err != nil {
		return nil, fmt.Errorf("secret %s is not a JSON object of strings: %w", ref, err)
	}
	b64, ok := data["key"]
	if !ok {
		return nil, fmt.Errorf("secret %s has no 'key' field", ref)
	}
	pem, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("secret %s: 'key' is not base64: %w", ref, err)
	}
	return pem, nil
}

// Delete deletes the secret and purges it once Key Vault has finished the deletion (N1 D6). A secret already deleted
// (by the pre-N1 DeleteKey, or a Destroy whose purge failed) is only purged. With purge protection, the recovery level
// is not purgeable: the secret stays soft-deleted, inaccessible until the retention period ends, and Delete succeeds
// with a warning. A refused delete or purge fails.
func (s *kvSecretsStore) Delete(ctx context.Context, ref string) error {
	if err := checkSecretName(ref); err != nil {
		return err
	}

	var level string
	deleted, err := s.cli.DeleteSecret(ctx, ref, nil)
	switch {
	case err == nil:
		level = recoveryLevel(deleted.Attributes)
		if !strings.Contains(level, "Purgeable") && level != "" {
			return s.purgeProtected(ref, level)
		}
		listed, listedLevel, err := s.waitForDeletion(ctx, ref, level)
		if err != nil {
			return err
		}
		if !listed {
			return nil // no soft delete: the deletion is final
		}
		if listedLevel != "" && !strings.Contains(listedLevel, "Purgeable") {
			return s.purgeProtected(ref, listedLevel)
		}
	case isNotFound(err):
		gone, err := s.cli.GetDeletedSecret(ctx, ref, nil)
		if isNotFound(err) {
			return fmt.Errorf("secret %s: %w", ref, softkeys.ErrNotFound)
		}
		if err != nil {
			return fmt.Errorf("could not read deleted secret %s: %w", ref, err)
		}
		if level = recoveryLevel(gone.Attributes); !strings.Contains(level, "Purgeable") && level != "" {
			return s.purgeProtected(ref, level)
		}
	default:
		return fmt.Errorf("could not delete secret %s: %w", ref, err)
	}

	return s.purge(ctx, ref)
}

// waitForDeletion polls until Key Vault lists ref as deleted, and returns true with the recovery level it lists. A
// recovery level without soft delete ("Purgeable") leaves nothing to list: it returns false once the secret is not
// listed. Only a listed level that says so skips the purge; a missing one does not.
func (s *kvSecretsStore) waitForDeletion(ctx context.Context, ref, level string) (bool, string, error) {
	deadline := time.Now().Add(s.wait)
	interval := s.poll
	for {
		gone, err := s.cli.GetDeletedSecret(ctx, ref, nil)
		switch {
		case err == nil:
			return true, recoveryLevel(gone.Attributes), nil
		case !isNotFound(err):
			return false, "", fmt.Errorf("could not read deleted secret %s: %w", ref, err)
		case level != "" && !strings.Contains(level, "Recoverable"):
			return false, "", nil
		}
		if time.Now().After(deadline) {
			return false, "", fmt.Errorf("the deletion of secret %s did not complete in %s; destroying the key again purges it", ref, s.wait)
		}
		if err := sleep(ctx, interval); err != nil {
			return false, "", err
		}
		interval = min(2*interval, time.Second)
	}
}

// purge purges the deleted secret, retrying while Key Vault reports the deletion still in progress (409).
func (s *kvSecretsStore) purge(ctx context.Context, ref string) error {
	deadline := time.Now().Add(s.wait)
	interval := s.poll
	for {
		_, err := s.cli.PurgeDeletedSecret(ctx, ref, nil)
		switch {
		case err == nil, isNotFound(err):
			return nil
		case isStatus(err, http.StatusForbidden):
			return fmt.Errorf("could not purge secret %s: the identity of the KMS needs the purge secret permission: %w", ref, err)
		case !isStatus(err, http.StatusConflict) || time.Now().After(deadline):
			return fmt.Errorf("could not purge secret %s: %w", ref, err)
		}
		if err := sleep(ctx, interval); err != nil {
			return err
		}
		interval = min(2*interval, time.Second)
	}
}

func (s *kvSecretsStore) purgeProtected(ref, level string) error {
	s.logger.Warnf("secret %s is deleted but cannot be purged (recovery level %s, purge protection): its material stays recoverable by a vault administrator until the retention period ends", ref, level)
	return nil
}

func checkSecretName(name string) error {
	if !secretNameRE.MatchString(name) {
		return fmt.Errorf("%w: %q", ErrInvalidSecretName, name)
	}
	return nil
}

func recoveryLevel(attrs *azsecrets.SecretAttributes) string {
	if attrs == nil || attrs.RecoveryLevel == nil {
		return ""
	}
	return *attrs.RecoveryLevel
}

// takenOr reports name as taken when err is nil (the lookup found a secret), and err otherwise.
func takenOr(name string, err error) error {
	if err == nil {
		return fmt.Errorf("secret %s already exists, active or deleted: an existing secret is never overwritten", name)
	}
	return fmt.Errorf("could not check that secret %s is free: %w", name, err)
}

func isNotFound(err error) bool { return isStatus(err, http.StatusNotFound) }

func isStatus(err error, status int) bool {
	var re *azcore.ResponseError
	return errors.As(err, &re) && re.StatusCode == status
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
