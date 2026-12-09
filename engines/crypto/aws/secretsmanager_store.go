package aws

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
	"github.com/lamassuiot/lamassuiot/v4/engines/crypto/softkeys"
)

// secretsAPI is the part of the Secrets Manager client the store uses.
type secretsAPI interface {
	CreateSecret(ctx context.Context, in *secretsmanager.CreateSecretInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.CreateSecretOutput, error)
	GetSecretValue(ctx context.Context, in *secretsmanager.GetSecretValueInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error)
	DescribeSecret(ctx context.Context, in *secretsmanager.DescribeSecretInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.DescribeSecretOutput, error)
	RestoreSecret(ctx context.Context, in *secretsmanager.RestoreSecretInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.RestoreSecretOutput, error)
	DeleteSecret(ctx context.Context, in *secretsmanager.DeleteSecretInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.DeleteSecretOutput, error)
}

// smStore is the softkeys.SecretStore of the engine: one secret per key, named after the key, holding
// {"key": base64(PEM)} as the engine always has (N1 D5). The reference of a new key is its ARN; a key stored before N1
// is referenced by its name. Secrets Manager accepts both wherever it takes a SecretId.
type smStore struct {
	cli secretsAPI
}

var _ softkeys.SecretStore = (*smStore)(nil)

// Put creates the secret. CreateSecret refuses a name already taken, also by a secret scheduled for deletion, so a key
// is never overwritten.
func (s *smStore) Put(ctx context.Context, name string, pem []byte) (string, error) {
	if name == "" {
		return "", errors.New("empty secret name")
	}
	value, err := json.Marshal(map[string]string{"key": base64.StdEncoding.EncodeToString(pem)})
	if err != nil {
		return "", err
	}
	out, err := s.cli.CreateSecret(ctx, &secretsmanager.CreateSecretInput{Name: aws.String(name), SecretString: aws.String(string(value))})
	if err != nil {
		return "", fmt.Errorf("could not create secret %s (an existing secret is never overwritten): %w", name, err)
	}
	return aws.ToString(out.ARN), nil
}

// Get returns the PEM of the current version.
func (s *smStore) Get(ctx context.Context, ref string) ([]byte, error) {
	out, err := s.cli.GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{SecretId: aws.String(ref)})
	if err != nil {
		return nil, notFoundOr(ref, err, "could not read secret")
	}
	if out.SecretString == nil {
		return nil, fmt.Errorf("secret %s has no string value", ref)
	}

	var data map[string]string
	if err := json.Unmarshal([]byte(*out.SecretString), &data); err != nil {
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

// Delete deletes the secret without a recovery window (N1 D6). A secret already scheduled for deletion (as the pre-N1
// DeleteKey left it) is restored first: Secrets Manager may accept a forced deletion of such a secret without deleting
// it, which would leave it recoverable until the window ends.
func (s *smStore) Delete(ctx context.Context, ref string) error {
	desc, err := s.cli.DescribeSecret(ctx, &secretsmanager.DescribeSecretInput{SecretId: aws.String(ref)})
	if err != nil {
		return notFoundOr(ref, err, "could not describe secret")
	}
	if desc.DeletedDate != nil {
		if _, err := s.cli.RestoreSecret(ctx, &secretsmanager.RestoreSecretInput{SecretId: aws.String(ref)}); err != nil {
			return fmt.Errorf("could not restore secret %s, scheduled for deletion, to delete it for good: %w", ref, err)
		}
	}
	_, err = s.cli.DeleteSecret(ctx, &secretsmanager.DeleteSecretInput{SecretId: aws.String(ref), ForceDeleteWithoutRecovery: aws.Bool(true)})
	if err != nil {
		return fmt.Errorf("could not delete secret %s: %w", ref, err)
	}
	return nil
}

// notFoundOr wraps softkeys.ErrNotFound when Secrets Manager does not hold ref, and err otherwise.
func notFoundOr(ref string, err error, msg string) error {
	var notFound *types.ResourceNotFoundException
	if errors.As(err, &notFound) {
		return fmt.Errorf("secret %s: %w", ref, softkeys.ErrNotFound)
	}
	return fmt.Errorf("%s %s: %w", msg, ref, err)
}
