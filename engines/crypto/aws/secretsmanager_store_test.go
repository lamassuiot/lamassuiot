package aws

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/cryptoengines"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/engines/crypto/softkeys"
	laws "github.com/lamassuiot/lamassuiot/v4/shared/aws"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- Store unit tests, against a fake client: the calls the store makes, and how it reads provider errors. ---

type fakeSecrets struct {
	calls       []string
	describe    *secretsmanager.DescribeSecretOutput
	describeErr error
	deleteErr   error
	getErr      error
}

func (f *fakeSecrets) CreateSecret(_ context.Context, in *secretsmanager.CreateSecretInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.CreateSecretOutput, error) {
	f.calls = append(f.calls, "Create")
	return &secretsmanager.CreateSecretOutput{ARN: aws.String("arn:" + *in.Name), Name: in.Name}, nil
}

func (f *fakeSecrets) GetSecretValue(_ context.Context, _ *secretsmanager.GetSecretValueInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error) {
	f.calls = append(f.calls, "Get")
	return nil, f.getErr
}

func (f *fakeSecrets) DescribeSecret(_ context.Context, _ *secretsmanager.DescribeSecretInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.DescribeSecretOutput, error) {
	f.calls = append(f.calls, "Describe")
	return f.describe, f.describeErr
}

func (f *fakeSecrets) RestoreSecret(_ context.Context, _ *secretsmanager.RestoreSecretInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.RestoreSecretOutput, error) {
	f.calls = append(f.calls, "Restore")
	return &secretsmanager.RestoreSecretOutput{}, nil
}

func (f *fakeSecrets) DeleteSecret(_ context.Context, in *secretsmanager.DeleteSecretInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.DeleteSecretOutput, error) {
	call := "Delete"
	if aws.ToBool(in.ForceDeleteWithoutRecovery) && in.RecoveryWindowInDays == nil {
		call = "ForceDelete"
	}
	f.calls = append(f.calls, call)
	return &secretsmanager.DeleteSecretOutput{}, f.deleteErr
}

func TestSecretsStoreDeleteForcesTheDeletion(t *testing.T) {
	fake := &fakeSecrets{describe: &secretsmanager.DescribeSecretOutput{ARN: aws.String("arn:obj")}}

	require.NoError(t, (&smStore{cli: fake}).Delete(context.Background(), "arn:obj"))
	assert.Equal(t, []string{"Describe", "ForceDelete"}, fake.calls)
}

// A secret the pre-N1 DeleteKey scheduled for deletion is restored first: a forced deletion of a secret already
// scheduled for deletion may be accepted without deleting it, which would leave it recoverable for the window (N1 D6).
func TestSecretsStoreDeleteForcesTheDeletionOfAScheduledSecret(t *testing.T) {
	fake := &fakeSecrets{describe: &secretsmanager.DescribeSecretOutput{ARN: aws.String("arn:obj"), DeletedDate: aws.Time(time.Now())}}

	require.NoError(t, (&smStore{cli: fake}).Delete(context.Background(), "arn:obj"))
	assert.Equal(t, []string{"Describe", "Restore", "ForceDelete"}, fake.calls)
}

func TestSecretsStoreReportsAMissingSecretAsNotFound(t *testing.T) {
	notFound := &types.ResourceNotFoundException{Message: aws.String("no such secret")}
	fake := &fakeSecrets{describeErr: notFound, getErr: notFound}
	store := &smStore{cli: fake}

	assert.ErrorIs(t, store.Delete(context.Background(), "arn:obj"), softkeys.ErrNotFound)
	_, err := store.Get(context.Background(), "arn:obj")
	assert.ErrorIs(t, err, softkeys.ErrNotFound)
	assert.Equal(t, []string{"Describe", "Get"}, fake.calls, "nothing is deleted")
}

// Any other error (access denied, throttling) fails the deletion, so a key whose material is still there is never
// marked destroyed (N1 D13).
func TestSecretsStoreDeleteFailsOnOtherErrors(t *testing.T) {
	denied := errors.New("AccessDeniedException: not authorized to perform secretsmanager:DeleteSecret")

	err := (&smStore{cli: &fakeSecrets{describeErr: denied}}).Delete(context.Background(), "arn:obj")
	require.Error(t, err)
	assert.NotErrorIs(t, err, softkeys.ErrNotFound)

	fake := &fakeSecrets{describe: &secretsmanager.DescribeSecretOutput{ARN: aws.String("arn:obj")}, deleteErr: denied}
	err = (&smStore{cli: fake}).Delete(context.Background(), "arn:obj")
	require.Error(t, err)
	assert.NotErrorIs(t, err, softkeys.ErrNotFound)
}

func TestSecretsStoreRefusesAnEmptyName(t *testing.T) {
	fake := &fakeSecrets{}
	_, err := (&smStore{cli: fake}).Put(context.Background(), "", []byte("pem"))
	assert.Error(t, err)
	assert.Empty(t, fake.calls)
}

// --- Integration tests, against LocalStack. ---

type smFixture struct {
	cli    *secretsmanager.Client
	engine cryptoengines.Backend
	legacy cryptoengines.CryptoEngine
}

func TestAWSSecretsManagerStore(t *testing.T) {
	beforeEach, containerCleanup, conf, err := laws.RunAWSEmulationLocalStackDocker(false)
	require.NoError(t, err)
	t.Cleanup(func() { _ = containerCleanup() })
	awsConf, err := laws.GetAwsSdkConfig(*conf)
	require.NoError(t, err)

	engine, err := NewAWSSecretManagerEngine(logrus.New().WithField("test", "SecretsManager"), *awsConf, map[string]any{})
	require.NoError(t, err)
	backend, ok := engine.(cryptoengines.Backend)
	require.True(t, ok, "the AWS Secrets Manager engine implements Backend natively")
	f := &smFixture{cli: secretsmanager.NewFromConfig(*awsConf), engine: backend, legacy: engine}

	for _, tt := range []struct {
		name string
		fn   func(t *testing.T, f *smFixture)
	}{
		{"GenerateStoresOneSecretNamedAfterTheObjectID", testSMGenerateStoresOneSecretNamedAfterTheObjectID},
		{"ImportStoresOneSecretNamedAfterTheObjectID", testSMImportStoresOneSecretNamedAfterTheObjectID},
		{"KeysWrittenByTheNativeBackendLoadThroughTheOldMethods", testSMNativeKeysLoadThroughTheOldMethods},
		{"DestroyLeavesNothingToRecover", testSMDestroyLeavesNothingToRecover},
		{"LegacyKeyThroughTheNativeBackend", testSMLegacyKeyThroughTheNativeBackend},
		{"ScheduledLegacyKeyIsDestroyedForGood", testSMScheduledLegacyKeyIsDestroyedForGood},
		{"GenerateNeverOverwritesASecret", testSMGenerateNeverOverwritesASecret},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.NoError(t, beforeEach())
			tt.fn(t, f)
		})
	}
}

// After Generate the provider holds exactly one secret for the key, named after the object id, with the value format of
// the pre-N1 engine; the reference is the ARN CreateSecret returned (N1, "No rename" and D5).
func testSMGenerateStoresOneSecretNamedAfterTheObjectID(t *testing.T, f *smFixture) {
	h, err := f.engine.Generate(context.Background(), cryptoengines.GenerateSpec{ID: "6f1c2a0e-obj", ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256})
	require.NoError(t, err)

	f.requireOnlySecret(t, "6f1c2a0e-obj", h.Ref().EngineKeyID, h.(cryptoengines.Signer).Public())
}

func testSMImportStoresOneSecretNamedAfterTheObjectID(t *testing.T, f *smFixture) {
	key := generateTestECDSA(t)

	h, err := f.engine.Import(context.Background(), cryptoengines.ImportSpec{ID: "obj-import", ObjectType: kmip.PrivateKey, Private: key})
	require.NoError(t, err)

	f.requireOnlySecret(t, "obj-import", h.Ref().EngineKeyID, key.Public())
}

// A KMS rolled back across N1 reads the keys the native backend wrote, by their ARN.
func testSMNativeKeysLoadThroughTheOldMethods(t *testing.T, f *smFixture) {
	h, err := f.engine.Generate(context.Background(), cryptoengines.GenerateSpec{ID: "obj-rollback", ObjectType: kmip.PrivateKey, Algorithm: kmip.RSA, Length: 2048})
	require.NoError(t, err)

	signer, err := f.legacy.GetPrivateKeyByID(context.Background(), h.Ref().EngineKeyID)
	require.NoError(t, err)
	assert.Equal(t, h.(cryptoengines.Signer).Public(), signer.Public())
}

// Destroy deletes the secret without a recovery window: it cannot be restored, and its name is free again (N1 D6).
func testSMDestroyLeavesNothingToRecover(t *testing.T, f *smFixture) {
	h, err := f.engine.Generate(context.Background(), cryptoengines.GenerateSpec{ID: "obj-destroy", ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256})
	require.NoError(t, err)

	require.NoError(t, f.engine.Destroy(context.Background(), h.Ref()))

	f.requireGone(t, "obj-destroy")
}

// A key written by the engine before N1, named after its digest, loads, signs and is destroyed for good through the
// native Backend with its digest as reference (N1 D4).
func testSMLegacyKeyThroughTheNativeBackend(t *testing.T, f *smFixture) {
	digest, _, err := f.legacy.CreateECDSAPrivateKey(context.Background(), elliptic.P256())
	require.NoError(t, err)

	ref := cryptoengines.KeyRef{ID: "obj-legacy", EngineKeyID: digest, ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256}
	h, err := f.engine.Load(context.Background(), ref)
	require.NoError(t, err)
	sum := sha256.Sum256([]byte("lamassu"))
	_, err = h.(cryptoengines.Signer).Sign(rand.Reader, sum[:], nil)
	require.NoError(t, err)

	require.NoError(t, f.engine.Destroy(context.Background(), ref))
	f.requireGone(t, digest)
}

// The pre-N1 DeleteKey scheduled the deletion with a 7-day window. Such a key no longer loads, and Destroy deletes it
// for good (N1 D6, D13).
func testSMScheduledLegacyKeyIsDestroyedForGood(t *testing.T, f *smFixture) {
	digest, _, err := f.legacy.CreateECDSAPrivateKey(context.Background(), elliptic.P256())
	require.NoError(t, err)
	require.NoError(t, f.legacy.DeleteKey(context.Background(), digest))

	ref := cryptoengines.KeyRef{ID: "obj-scheduled", EngineKeyID: digest, ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256}
	_, err = f.engine.Load(context.Background(), ref)
	require.Error(t, err)

	require.NoError(t, f.engine.Destroy(context.Background(), ref))
	f.requireGone(t, digest)
}

// CreateSecret refuses a name that is taken, also by a secret scheduled for deletion: a key is never overwritten.
func testSMGenerateNeverOverwritesASecret(t *testing.T, f *smFixture) {
	for _, name := range []string{"obj-taken", "obj-scheduled"} {
		_, err := f.cli.CreateSecret(context.Background(), &secretsmanager.CreateSecretInput{Name: aws.String(name), SecretString: aws.String(`{"key": "not a key"}`)})
		require.NoError(t, err)
	}
	_, err := f.cli.DeleteSecret(context.Background(), &secretsmanager.DeleteSecretInput{SecretId: aws.String("obj-scheduled"), RecoveryWindowInDays: aws.Int64(7)})
	require.NoError(t, err)

	for _, id := range []string{"obj-taken", "obj-scheduled"} {
		_, err = f.engine.Generate(context.Background(), cryptoengines.GenerateSpec{ID: id, ObjectType: kmip.PrivateKey, Algorithm: kmip.ECDSA, Length: 256})
		assert.Error(t, err, "Generate %q", id)
	}

	value, err := f.cli.GetSecretValue(context.Background(), &secretsmanager.GetSecretValueInput{SecretId: aws.String("obj-taken")})
	require.NoError(t, err)
	assert.Equal(t, `{"key": "not a key"}`, aws.ToString(value.SecretString))
}

// requireOnlySecret checks that name is the only secret, that ref is its ARN, and the pre-N1 value format:
// {"key": base64(PEM PKCS#8)} holding the key of public.
func (f *smFixture) requireOnlySecret(t *testing.T, name, ref string, public crypto.PublicKey) {
	t.Helper()
	list, err := f.cli.ListSecrets(context.Background(), &secretsmanager.ListSecretsInput{})
	require.NoError(t, err)
	require.Len(t, list.SecretList, 1)
	assert.Equal(t, name, aws.ToString(list.SecretList[0].Name))
	assert.Equal(t, aws.ToString(list.SecretList[0].ARN), ref)

	value, err := f.cli.GetSecretValue(context.Background(), &secretsmanager.GetSecretValueInput{SecretId: aws.String(name)})
	require.NoError(t, err)
	var data map[string]string
	require.NoError(t, json.Unmarshal([]byte(aws.ToString(value.SecretString)), &data))
	require.Len(t, data, 1)
	pemBytes, err := base64.StdEncoding.DecodeString(data["key"])
	require.NoError(t, err)
	block, _ := pem.Decode(pemBytes)
	require.NotNil(t, block)
	assert.Equal(t, "PRIVATE KEY", block.Type)
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	require.NoError(t, err)
	assert.True(t, public.(interface{ Equal(crypto.PublicKey) bool }).Equal(key.(crypto.Signer).Public()))
}

// requireGone checks that the secret cannot be described (so not scheduled for deletion either) nor restored. Deletion
// is asynchronous on the provider side, so it waits a little.
func (f *smFixture) requireGone(t *testing.T, name string) {
	t.Helper()
	assert.Eventually(t, func() bool {
		_, err := f.cli.DescribeSecret(context.Background(), &secretsmanager.DescribeSecretInput{SecretId: aws.String(name)})
		var notFound *types.ResourceNotFoundException
		return errors.As(err, &notFound)
	}, 10*time.Second, 200*time.Millisecond, "secret %s is deleted for good", name)
	_, err := f.cli.RestoreSecret(context.Background(), &secretsmanager.RestoreSecretInput{SecretId: aws.String(name)})
	assert.Error(t, err, "secret %s cannot be restored", name)
}

func generateTestECDSA(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}
