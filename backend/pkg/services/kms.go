package services

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/google/uuid"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/go-playground/validator/v10"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/cryptoengines"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/cryptoengines/legacy"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/keypolicy"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip/cryptopolicy"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/sirupsen/logrus"
)

type KMSMiddleware func(services.KMSService) services.KMSService

type Engine struct {
	Default bool
	Service cryptoengines.CryptoEngine
}

type KMSServiceBackend struct {
	service               services.KMSService
	policy                cryptopolicy.Policy    // AES compatibility modes (C4 D3)
	restricted            []models.AlgorithmRule // system crypto policy (deny-list), already resolved
	cryptoProfiles        storage.CryptoProfileRepo
	kmsStorage            storage.KMSKeysRepo
	cryptoEngines         map[string]*cryptoengines.CryptoEngine
	backends              map[string]cryptoengines.Backend
	nativeBackends        map[string]bool // engines that implement Backend themselves, not through legacy.Wrap
	defaultCryptoEngine   *cryptoengines.CryptoEngine
	defaultCryptoEngineID string
	logger                *logrus.Entry
}

type KMSServiceBuilder struct {
	Logger        *logrus.Entry
	CryptoEngines map[string]*Engine
	KMSStorage    storage.KMSKeysRepo
	// Policy turns on the AES compatibility modes (ECB, CBC); the zero value offers GCM only.
	Policy cryptopolicy.Policy
	// RestrictedAlgorithms is the resolved system crypto policy; nil means no restriction.
	RestrictedAlgorithms []models.AlgorithmRule
	// CryptoProfileStorage stores the crypto profiles; nil leaves the profile operations unavailable.
	CryptoProfileStorage storage.CryptoProfileRepo
}

var kmsValidator *validator.Validate

func NewKMSService(builder KMSServiceBuilder) (services.KMSService, error) {
	kmsValidator = validator.New()

	engines := map[string]*cryptoengines.CryptoEngine{}
	backends := map[string]cryptoengines.Backend{}
	nativeBackends := map[string]bool{}
	var defaultCryptoEngine *cryptoengines.CryptoEngine
	var defaultCryptoEngineID string

	for engineID, engineInstance := range builder.CryptoEngines {
		engines[engineID] = &engineInstance.Service
		// Every key operation goes through the Backend contract. An engine that implements it is used as
		// is; any other is wrapped by the legacy adapter.
		if backend, ok := engineInstance.Service.(cryptoengines.Backend); ok {
			backends[engineID] = backend
			nativeBackends[engineID] = true
		} else {
			backends[engineID] = legacy.Wrap(engineInstance.Service)
		}
		if engineInstance.Default {
			defaultCryptoEngine = &engineInstance.Service
			defaultCryptoEngineID = engineID
		}
	}

	if defaultCryptoEngine == nil {
		return nil, fmt.Errorf("could not find the default crypto engine")
	}

	svc := &KMSServiceBackend{
		cryptoEngines:         engines,
		backends:              backends,
		nativeBackends:        nativeBackends,
		defaultCryptoEngine:   defaultCryptoEngine,
		defaultCryptoEngineID: defaultCryptoEngineID,
		kmsStorage:            builder.KMSStorage,
		logger:                builder.Logger,
		policy:                builder.Policy,
		restricted:            builder.RestrictedAlgorithms,
		cryptoProfiles:        builder.CryptoProfileStorage,
	}

	svc.service = svc

	return svc, nil
}

func (svc *KMSServiceBackend) Close() {
	//no op
}

func (svc *KMSServiceBackend) SetService(service services.KMSService) {
	svc.service = service
}

func (svc *KMSServiceBackend) GetCryptoEngineProvider(ctx context.Context) ([]*models.CryptoEngineProvider, error) {
	info := []*models.CryptoEngineProvider{}
	for engineID, engine := range svc.cryptoEngines {
		engineInstance := *engine
		engineInfo := engineInstance.GetEngineConfig()
		// AES is not an x509 key type: listed from the backend's capabilities (C4 D11), on a copy of the engine's list.
		var aesSizes []int
		for _, length := range []int{128, 192, 256} {
			if backend, ok := svc.backends[engineID]; ok && backend.Capabilities().Supports(kmip.OpCreate, kmip.AES, length) {
				aesSizes = append(aesSizes, length)
			}
		}
		if len(aesSizes) > 0 {
			engineInfo.SupportedKeyTypes = append(slices.Clone(engineInfo.SupportedKeyTypes),
				models.SupportedKeyTypeInfo{Type: models.KeyTypeAES, Sizes: aesSizes})
		}
		info = append(info, &models.CryptoEngineProvider{
			CryptoEngineInfo: engineInfo,
			ID:               engineID,
			Default:          engineID == svc.defaultCryptoEngineID,
		})
	}

	return info, nil
}

// parse URIs such as
// pkcs11:token-id=<engineID>;id=<keyID>;type=<keyType>
// pkcs11:token-id=<engineID>;label=<alias>;type=<keyType>
func parsePKCS11ID(id string) (engineID, keyID, keyType string, err error) {
	if !strings.HasPrefix(id, "pkcs11:") {
		return "", "", "", errors.New("invalid id format: missing pkcs11 prefix")
	}
	params := strings.TrimPrefix(id, "pkcs11:")
	parts := strings.Split(params, ";")
	m := make(map[string]string)
	for _, part := range parts {
		kv := strings.SplitN(part, "=", 2)
		if len(kv) == 2 {
			m[kv[0]] = kv[1]
		}
	}
	engineID, ok1 := m["token-id"]
	keyID, ok2 := m["id"]
	keyType, ok3 := m["type"]
	if !ok1 || !ok2 || !ok3 {
		return "", "", "", errors.New("invalid id format: missing required fields")
	}
	return engineID, keyID, keyType, nil
}

func parseAlgorithm(inputAlgorithm string) (hash crypto.Hash, isRSA, isPSS bool, err error) {
	switch inputAlgorithm {
	case "RSASSA_PKCS1_V1_5_SHA_256":
		isRSA = true
		hash = crypto.SHA256
	case "RSASSA_PKCS1_V1_5_SHA_384":
		isRSA = true
		hash = crypto.SHA384
	case "RSASSA_PKCS1_V1_5_SHA_512":
		isRSA = true
		hash = crypto.SHA512
	case "RSASSA_PSS_SHA_256":
		isRSA = true
		isPSS = true
		hash = crypto.SHA256
	case "RSASSA_PSS_SHA_384":
		isRSA = true
		isPSS = true
		hash = crypto.SHA384
	case "RSASSA_PSS_SHA_512":
		isRSA = true
		isPSS = true
		hash = crypto.SHA512
	case "ECDSA_SHA_256":
		isRSA = false
		hash = crypto.SHA256
	case "ECDSA_SHA_384":
		isRSA = false
		hash = crypto.SHA384
	case "ECDSA_SHA_512":
		isRSA = false
		hash = crypto.SHA512
	default:
		err = errors.New("unsupported algorithm")
	}
	return
}

// Helper to calculate digest
func calculateDigest(hash crypto.Hash, messageType models.SignMessageType, message []byte) ([]byte, error) {
	if messageType == models.Raw {
		hasher := hash.New()
		hasher.Write(message)
		return hasher.Sum(nil), nil
	}

	if len(message) != hash.Size() {
		return nil, errors.New("invalid digest size")
	}

	return message, nil
}

func (svc *KMSServiceBackend) GetKeys(ctx context.Context, input services.GetKeysInput) (string, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	nextBookmark, err := svc.kmsStorage.SelectAll(ctx, storage.StorageListRequest[models.Key]{
		ExhaustiveRun: input.ExhaustiveRun,
		ApplyFunc:     input.ApplyFunc,
		QueryParams:   input.QueryParameters,
		ExtraOpts:     nil,
	})
	if err != nil {
		lFunc.Errorf("something went wrong while reading all Requests from storage engine: %s", err)
		return "", err
	}

	return nextBookmark, nil
}

func (svc *KMSServiceBackend) GetKey(ctx context.Context, input services.GetKeyInput) (*models.Key, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := kmsValidator.Struct(input)
	if err != nil {
		lFunc.Errorf("GetKeyInput struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	// Each identifier shape addresses a key by itself: a PKCS#11 URI (its engine in token-id), an id, the digest of the
	// public key (a search: it resolves while one engine holds it and is rejected once several do) and an alias (unique
	// since C2; a duplicate stored before is ambiguous). An id or a digest is never looked up as an alias, and the
	// engine's own reference of a key (its engine key id) is not an identifier on its own (C2, D14).
	if strings.HasPrefix(input.Identifier, "pkcs11:") {
		return svc.keyOfPKCS11URI(ctx, lFunc, input.Identifier)
	}

	if chelpers.IsKeyUUID(input.Identifier) {
		lFunc.Debugf("checking if Key '%s' exists via ID", input.Identifier)
		exists, key, err := svc.kmsStorage.SelectExistsByID(ctx, strings.ToLower(input.Identifier))
		if err != nil {
			lFunc.Errorf("something went wrong while checking if key '%s' exists in storage engine: %s", input.Identifier, err)
			return nil, err
		}
		if !exists {
			lFunc.Infof("key %s can not be found in storage engine", input.Identifier)
			return nil, errs.ErrKeyNotFound
		}
		return key, nil
	}

	if chelpers.IsKeyDigest(input.Identifier) {
		lFunc.Debugf("checking if Key '%s' exists via digest", input.Identifier)
		copies, err := svc.kmsStorage.SelectByDigest(ctx, strings.ToLower(input.Identifier))
		if err != nil {
			lFunc.Errorf("something went wrong while checking if digest '%s' exists in storage engine: %s", input.Identifier, err)
			return nil, err
		}
		if len(copies) == 0 {
			lFunc.Infof("key %s can not be found in storage engine via digest", input.Identifier)
			return nil, errs.ErrKeyNotFound
		}
		return singleCopy(lFunc, input.Identifier, copies)
	}

	lFunc.Debugf("checking if Key '%s' exists via Alias", input.Identifier)
	keys, err := svc.kmsStorage.SelectByAlias(ctx, input.Identifier)
	if err != nil {
		lFunc.Errorf("something went wrong while checking if alias '%s' exists in storage engine: %s", input.Identifier, err)
		return nil, err
	}
	switch len(keys) {
	case 0:
		lFunc.Infof("key %s can not be found in storage engine via alias", input.Identifier)
		return nil, errs.ErrKeyNotFound
	case 1:
		return keys[0], nil
	default:
		lFunc.Infof("alias %s is held by %d keys", input.Identifier, len(keys))
		return nil, errs.ErrKeyAliasAmbiguous
	}
}

// keyOfPKCS11URI resolves pkcs11:token-id=<engine>;id=<id>;type=<type>. The id is the key's id since C2; a URI stored
// before carries the key_id the engine held the key under, which the migration recorded in legacy_key_ids. A key the
// engine holds under the same reference it reported is found by it too, and so is the engine's copy of a digest.
func (svc *KMSServiceBackend) keyOfPKCS11URI(ctx context.Context, lFunc *logrus.Entry, uri string) (*models.Key, error) {
	engineID, id, _, err := parsePKCS11ID(uri)
	if err != nil {
		lFunc.Errorf("failed to parse PKCS11 ID: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	if chelpers.IsKeyUUID(id) {
		exists, key, err := svc.kmsStorage.SelectExistsByID(ctx, strings.ToLower(id))
		if err != nil {
			lFunc.Errorf("something went wrong while checking if key '%s' exists in storage engine: %s", id, err)
			return nil, err
		}
		if exists && key.EngineID == engineID {
			return key, nil
		}
	}

	exists, key, err := svc.kmsStorage.SelectByLegacyID(ctx, engineID, id)
	if err != nil {
		lFunc.Errorf("something went wrong while looking up key '%s' of engine '%s' stored before C2: %s", id, engineID, err)
		return nil, err
	}
	if exists {
		return key, nil
	}

	exists, key, err = svc.kmsStorage.SelectByEngineKeyID(ctx, engineID, id)
	if err != nil {
		lFunc.Errorf("something went wrong while looking up key '%s' of engine '%s': %s", id, engineID, err)
		return nil, err
	}
	if exists {
		return key, nil
	}

	// A native engine (N1, N2) holds a key under its object id, not under its digest as the legacy engines did: the
	// digest in id= still names that engine's copy, the engine making it unambiguous.
	if chelpers.IsKeyDigest(id) {
		copies, err := svc.kmsStorage.SelectByDigest(ctx, strings.ToLower(id))
		if err != nil {
			lFunc.Errorf("something went wrong while looking up the digest '%s' in engine '%s': %s", id, engineID, err)
			return nil, err
		}
		for _, k := range copies {
			if k.EngineID == engineID && k.HasPrivateKey {
				return k, nil
			}
		}
	}
	lFunc.Infof("key %s can not be found in engine %s", id, engineID)
	return nil, errs.ErrKeyNotFound
}

// singleCopy returns the key a digest found in the storage. The same public key can live in several engines at once,
// and then its digest does not address a single key: the caller must say which, rather than have a copy picked
// silently.
func singleCopy(lFunc *logrus.Entry, identifier string, copies []*models.Key) (*models.Key, error) {
	if len(copies) == 1 {
		return copies[0], nil
	}

	engineIDs := make([]string, len(copies))
	for i, k := range copies {
		engineIDs[i] = k.EngineID
	}
	lFunc.Infof("identifier %s is held by engines %v; an engine must be specified", identifier, engineIDs)
	return nil, errs.ErrKeyEngineRequired
}

func (svc *KMSServiceBackend) GetKeysByPublicKey(ctx context.Context, input services.GetKeysByPublicKeyInput) ([]*models.Key, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := kmsValidator.Struct(input)
	if err != nil {
		lFunc.Errorf("GetKeysByPublicKeyInput struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	// Every copy of the key carries the digest of its public key, whatever reference its engine holds it under.
	digest, err := chelpers.PublicKeyDigest(input.PublicKey)
	if err != nil {
		lFunc.Errorf("could not compute the digest of the public key: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	copies, err := svc.kmsStorage.SelectByDigest(ctx, digest)
	if err != nil {
		lFunc.Errorf("something went wrong while looking up digest '%s' in storage engine: %s", digest, err)
		return nil, err
	}
	if input.EngineID == "" {
		return copies, nil
	}
	return slices.DeleteFunc(copies, func(k *models.Key) bool { return k.EngineID != input.EngineID }), nil
}

func (svc *KMSServiceBackend) GetKeyStats(ctx context.Context, input services.GetKeyStatsInput) (*models.KeyStats, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	stats := &models.KeyStats{
		KeysDistributionPerEngine:    make(map[string]int),
		KeysDistributionPerAlgorithm: make(map[string]int),
	}

	// Get total count
	totalCount, err := svc.kmsStorage.CountWithFilters(ctx, input.QueryParameters)
	if err != nil {
		lFunc.Errorf("failed to count total keys: %s", err)
		return nil, err
	}
	stats.TotalKeys = totalCount

	// Count keys per engine
	for engineID := range svc.cryptoEngines {
		count, err := svc.kmsStorage.CountByEngineWithFilters(ctx, engineID, input.QueryParameters)
		if err != nil {
			lFunc.Errorf("failed to count keys for engine %s: %s", engineID, err)
			stats.KeysDistributionPerEngine[engineID] = -1
		} else {
			stats.KeysDistributionPerEngine[engineID] = count
		}
	}

	// Count keys per algorithm
	algorithms := []string{"RSA", "ECDSA", "Ed25519", "AES"}
	for _, algorithm := range algorithms {
		// Create a combined filter with algorithm
		combinedParams := &resources.QueryParameters{}

		// Copy existing filters
		if input.QueryParameters != nil {
			combinedParams.Filters = append([]resources.FilterOption{}, input.QueryParameters.Filters...)
			combinedParams.Sort = input.QueryParameters.Sort
			combinedParams.PageSize = input.QueryParameters.PageSize
			combinedParams.NextBookmark = input.QueryParameters.NextBookmark
		}

		// Add algorithm filter
		combinedParams.Filters = append(combinedParams.Filters, resources.FilterOption{
			Field:           "algorithm",
			FilterOperation: resources.StringContains,
			Value:           algorithm,
		})

		count, err := svc.kmsStorage.CountWithFilters(ctx, combinedParams)
		if err != nil {
			lFunc.Errorf("failed to count keys for algorithm %s: %s", algorithm, err)
			stats.KeysDistributionPerAlgorithm[algorithm] = -1
		} else {
			stats.KeysDistributionPerAlgorithm[algorithm] = count
		}
	}

	return stats, nil
}

// GetCryptoPolicy returns the effective system crypto policy.
func (svc *KMSServiceBackend) GetCryptoPolicy(ctx context.Context) (*models.CryptoPolicy, error) {
	rules := slices.Clone(svc.restricted)
	if rules == nil {
		rules = []models.AlgorithmRule{}
	}
	return &models.CryptoPolicy{
		RestrictedAlgorithms: rules,
		AESModes:             models.AESModes{AllowECB: svc.policy.AllowECB, AllowCBC: svc.policy.AllowCBC},
		Hash:                 keypolicy.Hash(rules),
		Baseline:             keypolicy.BaselineV4,
	}, nil
}

// checkKeyPolicy refuses a key spec the system crypto policy restricts and then, when profileID is set, one the crypto
// profile does not allow. An unknown profile is a bad request, never a skipped check.
func (svc *KMSServiceBackend) checkKeyPolicy(ctx context.Context, profileID, alg string, size int) error {
	if err := keypolicy.CheckSystem(svc.restricted, alg, size); err != nil {
		return err
	}
	if profileID == "" {
		return nil
	}
	profile, err := svc.service.GetCryptoProfile(ctx, services.GetCryptoProfileInput{ID: profileID})
	if errors.Is(err, errs.ErrCryptoProfileNotFound) {
		return fmt.Errorf("%w: %w", errs.ErrValidateBadRequest, err)
	}
	if err != nil {
		return err
	}
	return keypolicy.CheckProfile(*profile, alg, size)
}

// withCryptoMarks returns a copy of metadata (or a new map) carrying the crypto marks of the key spec.
func (svc *KMSServiceBackend) withCryptoMarks(metadata map[string]any, alg string, size int) map[string]any {
	out := make(map[string]any, len(metadata)+2)
	maps.Copy(out, metadata)
	maps.Copy(out, keypolicy.Marks(svc.restricted, alg, size))
	return out
}

func (svc *KMSServiceBackend) CreateKey(ctx context.Context, input services.CreateKeyInput) (*models.Key, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := kmsValidator.Struct(input)
	if err != nil {
		lFunc.Errorf("CreateKeyInput struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	if input.Algorithm == "" || input.Size == 0 {
		lFunc.Error("algorithm and size are required")
		return nil, errs.ErrValidateBadRequest
	}
	if input.Algorithm == kmip.EC.String() {
		input.Algorithm = kmip.ECDSA.String() // KMIP's EC is stored as ECDSA (C4 D13)
	}

	engineID := input.EngineID
	if engineID == "" {
		engineID = svc.defaultCryptoEngineID
	}
	backend, ok := svc.backends[engineID]
	if !ok {
		lFunc.Errorf("engine with id %s not found", engineID)
		return nil, fmt.Errorf("crypto engine not found")
	}

	symmetric := input.Algorithm == kmip.AES.String()
	op := kmip.OpCreateKeyPair
	if symmetric {
		op = kmip.OpCreate
	}
	err = svc.checkKeySpecEngineCompliance(op, input.Algorithm, input.Size, engineID, backend)
	if err != nil {
		lFunc.Errorf("key spec (type and size) is not compliant with the selected engine: %s", err)
		return nil, err
	}
	if err := svc.checkKeyPolicy(ctx, input.CryptoProfileID, input.Algorithm, input.Size); err != nil {
		lFunc.Infof("key refused: %s", err)
		return nil, err
	}

	alg, ok := kmipAlgorithm(input.Algorithm)
	if !ok {
		lFunc.Errorf("unsupported algorithm: %s", input.Algorithm)
		return nil, errors.New("unknown or unsupported algorithm")
	}
	if alg == kmip.ECDSA && !slices.Contains([]int{224, 256, 384, 521}, input.Size) {
		lFunc.Error("invalid ECDSA key size")
		return nil, errors.New("invalid ECDSA key size")
	}

	creation, err := svc.keyCreation(input, symmetric)
	if err != nil {
		lFunc.Errorf("invalid key attributes: %s", err)
		return nil, err
	}

	id := uuid.NewString() // the KMS assigns the object id before calling the backend (C2)
	name := ""
	if input.Name != "" {
		name = keyName(input.Name, id)
		if err := svc.checkNameFree(ctx, lFunc, name, ""); err != nil {
			return nil, err
		}
	}
	if input.PublicName != "" {
		if input.PublicName == name {
			return nil, fmt.Errorf("%w: %s", errs.ErrKeyNameExists, input.PublicName)
		}
		if err := svc.checkNameFree(ctx, lFunc, input.PublicName, ""); err != nil {
			return nil, err
		}
	}

	objectType := kmip.PrivateKey
	if symmetric {
		objectType = kmip.SymmetricKey
	}
	handle, err := backend.Generate(ctx, cryptoengines.GenerateSpec{ID: id, ObjectType: objectType, Algorithm: alg, Length: input.Size})
	if err != nil {
		lFunc.Errorf("error creating %s key: %s", input.Algorithm, err)
		if alg == kmip.RSA {
			return nil, errors.New("failed to create RSA private key")
		}
		return nil, err
	}
	defer cryptoengines.Close(handle)

	// Initialize tags and metadata with defaults if not provided
	tags := input.Tags
	if tags == nil {
		tags = []string{}
	}

	metadata := svc.withCryptoMarks(input.Metadata, input.Algorithm, input.Size)

	kmsKey := models.Key{
		ID:          id,
		EngineID:    engineID,
		EngineKeyID: handle.Ref().EngineKeyID,
		Name:        name,
		Aliases:     []string{},
		Algorithm:   input.Algorithm,
		Size:        input.Size,
		CreationTS:  creation.now,
		Tags:        tags,
		Metadata:    metadata,
	}
	if !symmetric {
		signer, ok := handle.(cryptoengines.Signer)
		if !ok {
			lFunc.Errorf("engine %s returned a private key that cannot sign", engineID)
			return nil, errors.New("unknown or unsupported algorithm")
		}
		pubBytes, err := x509.MarshalPKIXPublicKey(signer.Public())
		if err != nil {
			lFunc.Errorf("marshal public key error: %s", err)
			return nil, errors.New("failed to marshal public key")
		}
		pemBlock := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubBytes})
		kmsKey.PublicKeyID = uuid.NewString()
		kmsKey.Digest = chelpers.SPKIDigest(pubBytes)
		kmsKey.HasPrivateKey = true
		kmsKey.PublicKey = base64.StdEncoding.EncodeToString(pemBlock)
	}

	creation.in.Key = &kmsKey
	creation.in.ObjectType = objectType
	creation.in.PublicName = input.PublicName
	stored, err := svc.kmsStorage.InsertKey(ctx, creation.in)
	if err != nil {
		svc.discardUnstoredMaterial(ctx, lFunc, engineID, backend, handle.Ref(), err)
		return nil, err
	}
	return stored, nil
}

// keyCreationInput is what CreateKey stores besides the key's identity and material.
type keyCreationInput struct {
	in  storage.KeyCreation
	now time.Time
}

// Usage mask bits each object type can use (C4): what the KMS enforces by the operation itself.
const (
	symmetricUsageBits = kmip.UsageEncrypt | kmip.UsageDecrypt
	privateUsageBits   = kmip.UsageSign | kmip.UsageCertificateSign | kmip.UsageCRLSign
	publicUsageBits    = kmip.UsageVerify
)

// keyCreation checks the KMIP attributes of a creation (masks, parameters) and computes the activation date: the
// request's, or now unless the key is to start Pre-Active (C4 D8).
func (svc *KMSServiceBackend) keyCreation(input services.CreateKeyInput, symmetric bool) (keyCreationInput, error) {
	now := time.Now()
	out := keyCreationInput{now: now, in: storage.KeyCreation{UsageLimits: input.UsageLimits}}
	switch {
	case input.ActivationDate != nil:
		out.in.ActivationDate = input.ActivationDate
	case !input.PreActive:
		out.in.ActivationDate = &now
	}

	mask := func(given *kmip.UsageMask, def, allowed kmip.UsageMask) (int, error) {
		if given == nil {
			return int(def), nil
		}
		if *given == 0 || *given&^allowed != 0 {
			return 0, fmt.Errorf("%w: usage mask %v is not allowed for this object type", errs.ErrValidateBadRequest, given.Names())
		}
		return int(*given), nil
	}
	var err error
	if symmetric {
		if input.PublicUsageMask != nil || input.PublicName != "" {
			return out, fmt.Errorf("%w: a symmetric key has no public object", errs.ErrValidateBadRequest)
		}
		if out.in.UsageMask, err = mask(input.UsageMask, symmetricUsageBits, symmetricUsageBits); err != nil {
			return out, err
		}
		if input.Parameters != nil {
			if err := svc.policy.Allowed(*input.Parameters); err != nil {
				return out, policyError(err)
			}
			// A default no encryption could use (a hash, another algorithm, an unknown padding) is refused here, before
			// any material is generated, rather than leaving a key that never encrypts.
			if _, err := svc.policy.Resolve(nil, input.Parameters, kmip.AES, kmip.OpEncrypt, nil); err != nil {
				return out, policyError(err)
			}
			out.in.Parameters = input.Parameters
		}
		return out, nil
	}
	if input.Parameters != nil {
		return out, fmt.Errorf("%w: only symmetric keys keep Cryptographic Parameters", errs.ErrValidateBadRequest)
	}
	if out.in.UsageMask, err = mask(input.UsageMask, privateUsageBits, privateUsageBits); err != nil {
		return out, err
	}
	if out.in.PublicUsageMask, err = mask(input.PublicUsageMask, publicUsageBits, publicUsageBits); err != nil {
		return out, err
	}
	return out, nil
}

// policyError maps the errors of the crypto policy to the KMS errors.
func policyError(err error) error {
	switch {
	case errors.Is(err, cryptopolicy.ErrFeatureNotSupported):
		return errs.ErrFeatureNotSupported
	case errors.Is(err, cryptopolicy.ErrBadParameters):
		return errs.ErrBadCryptographicParameters
	}
	return err
}

func (svc *KMSServiceBackend) ImportKey(ctx context.Context, input services.ImportKeyInput) (*models.Key, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := kmsValidator.Struct(input)
	if err != nil {
		lFunc.Errorf("ImportKeyInput struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	engineID := input.EngineID
	if engineID == "" {
		engineID = svc.defaultCryptoEngineID
	}
	backend, ok := svc.backends[engineID]
	if !ok {
		lFunc.Errorf("engine with id %s not found", engineID)
		return nil, fmt.Errorf("crypto engine not found")
	}

	var (
		publicKey crypto.PublicKey
		algorithm string
		size      int
	)
	switch k := input.PrivateKey.(type) {
	case *rsa.PrivateKey:
		publicKey, algorithm, size = &k.PublicKey, "RSA", k.N.BitLen()
	case *ecdsa.PrivateKey:
		publicKey, algorithm, size = &k.PublicKey, "ECDSA", k.Params().BitSize
	default:
		lFunc.Errorf("unsupported private key type")
		return nil, errors.New("unsupported private key type")
	}

	err = svc.checkKeySpecEngineCompliance(kmip.OpRegister, algorithm, size, engineID, backend)
	if err != nil {
		lFunc.Errorf("key spec (type and size) is not compliant with the selected engine: %s", err)
		return nil, err
	}
	if err := svc.checkKeyPolicy(ctx, input.CryptoProfileID, algorithm, size); err != nil {
		lFunc.Infof("imported key refused: %s", err)
		return nil, err
	}

	pubBytes, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		lFunc.Errorf("failed to marshal public key: %s", err)
		return nil, errors.New("failed to marshal public key")
	}
	digest := chelpers.SPKIDigest(pubBytes)

	// An engine stores a public key once: a key of this engine that holds the private key is the same key and is
	// refused before anything is written to the engine; the database says whether the KMS holds a key, the engine is
	// not asked. A key with the public key only (the key of a deleted CA) becomes a pair with the imported private key,
	// so the certificates that reference it get a key that can sign again (C2 decision 12).
	// An import needs only the global create permission, so the caller learns the id of that key without read or
	// update on it. This is accepted: only who holds the private key gets here, and they can already sign with it
	// outside Lamassu (RFC-008, section 7).
	// The errors of the storage and of the engine are logged, not returned: their text can carry hosts, URLs or ARNs.
	copies, err := svc.kmsStorage.SelectByDigest(ctx, digest)
	if err != nil {
		lFunc.Errorf("could not look up the public key of the imported key: %s", err)
		return nil, errors.New("could not look up the public key of the imported key")
	}
	var publicOnly *models.Key
	for _, k := range copies {
		// Compromise is for good: compromised material is not imported again, even once its key is destroyed (C3).
		if k.State == kmip.StateCompromised.String() || k.State == kmip.StateDestroyedCompromised.String() {
			lFunc.Infof("the imported key is compromised as key %s", k.ID)
			return nil, fmt.Errorf("%w: this key material is compromised (key %s)", errs.ErrKeyWrongState, k.ID)
		}
		if k.HasPrivateKey && k.EngineID == engineID {
			lFunc.Infof("engine %s already holds this key as %s", engineID, k.ID)
			return nil, fmt.Errorf("%w: engine %s already holds this key as %s", errs.ErrKeyAlreadyExists, engineID, k.ID)
		}
		if !k.HasPrivateKey && publicOnly == nil {
			publicOnly = k
		}
	}

	// A pair completes a public-only key that is still usable: a Deactivated one would otherwise come back Active.
	if publicOnly != nil && publicOnly.State != kmip.StateActive.String() && publicOnly.State != kmip.StatePreActive.String() {
		lFunc.Infof("key %s is %s: not completing it with the imported private key", publicOnly.ID, publicOnly.State)
		return nil, fmt.Errorf("%w: key %s holding this public key is %s", errs.ErrKeyWrongState, publicOnly.ID, publicOnly.State)
	}

	id := uuid.NewString()
	name := keyName(input.Name, id)
	if publicOnly == nil || publicOnly.Name == "" { // otherwise the pair keeps the name of the public-only key
		if err := svc.checkNameFree(ctx, lFunc, name, ""); err != nil {
			return nil, err
		}
	}

	handle, err := backend.Import(ctx, cryptoengines.ImportSpec{ID: id, ObjectType: kmip.PrivateKey, Private: input.PrivateKey})
	if err != nil {
		lFunc.Errorf("failed to import private key: %s", err)
		return nil, errors.New("failed to import private key")
	}
	if _, ok := handle.(cryptoengines.Signer); !ok {
		lFunc.Errorf("engine %s returned a private key that cannot sign", engineID)
		return nil, errors.New("failed to import private key")
	}

	if publicOnly != nil {
		pair, err := svc.completePair(ctx, lFunc, publicOnly, &models.Key{
			ID:          id,
			EngineID:    engineID,
			EngineKeyID: handle.Ref().EngineKeyID,
			Name:        name,
		})
		if err != nil {
			svc.discardUnstoredMaterial(ctx, lFunc, engineID, backend, handle.Ref(), err)
			return nil, err
		}
		return pair, nil
	}

	pemBlockPub := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubBytes})
	base64PEM := base64.StdEncoding.EncodeToString(pemBlockPub)

	// Initialize tags and metadata with defaults if not provided
	tags := input.Tags
	if tags == nil {
		tags = []string{}
	}

	metadata := svc.withCryptoMarks(input.Metadata, algorithm, size)

	kmsKey := models.Key{
		ID:            id,
		PublicKeyID:   uuid.NewString(),
		Digest:        digest,
		EngineID:      engineID,
		EngineKeyID:   handle.Ref().EngineKeyID,
		Name:          name,
		Aliases:       []string{},
		HasPrivateKey: true,
		Algorithm:     algorithm,
		Size:          size,
		PublicKey:     base64PEM,
		CreationTS:    time.Now(),
		Tags:          tags,
		Metadata:      metadata,
	}

	stored, err := svc.kmsStorage.Insert(ctx, &kmsKey)
	if err != nil {
		svc.discardUnstoredMaterial(ctx, lFunc, engineID, backend, handle.Ref(), err)
		return nil, err
	}
	return stored, nil
}

// completePair links the private key just imported to the public-only key that carries its public key. The pair keeps
// what the public-only key had (its name, aliases, tags and metadata); the name of the import is used only when it had
// none.
func (svc *KMSServiceBackend) completePair(ctx context.Context, lFunc *logrus.Entry, publicOnly, private *models.Key) (*models.Key, error) {
	pair, err := svc.kmsStorage.CompletePair(ctx, publicOnly.ID, private)
	if errors.Is(err, errs.ErrKeyNotFound) {
		lFunc.Errorf("key %s was deleted while its private key was imported", publicOnly.ID)
		return nil, errs.ErrKeyNotFound
	}
	if errors.Is(err, errs.ErrKeyNameExists) {
		lFunc.Infof("the name of the imported key is used by another key: %s", err)
		return nil, errs.ErrKeyNameExists
	}
	if errors.Is(err, errs.ErrKeyAlreadyExists) {
		lFunc.Infof("another import completed key %s meanwhile: %s", publicOnly.ID, err)
		return nil, errs.ErrKeyAlreadyExists
	}
	if err != nil {
		lFunc.Errorf("could not record the private key of key %s: %s", publicOnly.ID, err)
		return nil, errors.New("could not record the imported private key")
	}
	lFunc.Infof("key %s now holds the imported private key as %s", publicOnly.ID, pair.ID)
	return pair, nil
}

// discardUnstoredMaterial destroys the material a native backend stored under a new id when storing its object failed
// and the error proves that no row was written (a constraint or validation error), so no orphan is left (N1 D10). Any
// other error may hide a commit, so the material is kept and only logged as a possible orphan: a dropped connection, a
// timeout, and also ErrKeyNotFound, which the store returns when it cannot reread a row after committing it. Behind the legacy adapter
// nothing is destroyed: a legacy engine names keys by digest, so the reference may belong to a committed row.
func (svc *KMSServiceBackend) discardUnstoredMaterial(ctx context.Context, lFunc *logrus.Entry, engineID string, backend cryptoengines.Backend, ref cryptoengines.KeyRef, storeErr error) {
	if !svc.nativeBackends[engineID] {
		return
	}
	noRowWritten := errors.Is(storeErr, errs.ErrKeyAlreadyExists) || errors.Is(storeErr, errs.ErrKeyNameExists) ||
		errors.Is(storeErr, errs.ErrValidateBadRequest)
	if !noRowWritten {
		lFunc.Warnf("key %s may be an orphan in engine %s (reference %s): storing it failed and may have committed", ref.ID, engineID, ref.EngineKeyID)
		return
	}
	if err := backend.Destroy(ctx, ref); err != nil {
		lFunc.Errorf("key %s is an orphan in engine %s (reference %s): storing it failed and destroying its material failed: %s", ref.ID, engineID, ref.EngineKeyID, err)
		return
	}
	lFunc.Infof("key %s was not stored: its material was destroyed in engine %s", ref.ID, engineID)
}

// keyName is the name a key is stored under: a name of the forms Lamassu generates gets the suffix of the key's id,
// so that they never collide (C2, "Names"). A name that already ends with this key's suffix is kept as is.
func keyName(name, id string) string {
	if !chelpers.IsGeneratedKeyName(name) {
		return name
	}
	if suffixed := chelpers.SuffixKeyName("", id); strings.HasSuffix(name, suffixed) || strings.HasSuffix(name, " · "+id) {
		return name
	}
	return chelpers.SuffixKeyName(name, id)
}

// checkNameFree refuses a name that another key than exceptID has, before the engine is called: the storage refuses it
// too, but a key generated or imported in the engine would then stay there without a row.
func (svc *KMSServiceBackend) checkNameFree(ctx context.Context, lFunc *logrus.Entry, name, exceptID string) error {
	if name == "" {
		return nil
	}
	exists, other, err := svc.kmsStorage.SelectExistsByName(ctx, name)
	if err != nil {
		lFunc.Errorf("could not check whether name %q is in use: %s", name, err)
		return errors.New("could not check whether the key name is in use")
	}
	if exists && other.ID != exceptID {
		lFunc.Infof("name %q is used by key %s", name, other.ID)
		return errs.ErrKeyNameExists
	}
	return nil
}

// checkKeySpecEngineCompliance checks that backend, the engine engineID, can do op (Create Key Pair for a created
// key, Register for an imported one) with keys of that type and size.
func (svc *KMSServiceBackend) checkKeySpecEngineCompliance(op kmip.Operation, keyType string, size int, engineID string, backend cryptoengines.Backend) error {
	provider := ""
	if engine, ok := svc.cryptoEngines[engineID]; ok {
		provider = (*engine).GetEngineConfig().Provider
	}
	caps := backend.Capabilities()

	alg, ok := kmipAlgorithm(keyType)
	if ok && caps.Supports(op, alg, size) {
		return nil
	}
	if ok && slices.ContainsFunc(caps.Items, func(c cryptoengines.Capability) bool {
		return c.Operation == op && c.Algorithm == alg
	}) {
		return fmt.Errorf("key size %d is not supported for key type %s in engine %s", size, keyType, provider)
	}

	return fmt.Errorf("key type %s is not supported in engine %s", keyType, provider)
}

func (svc *KMSServiceBackend) UpdateKeyMetadata(ctx context.Context, input services.UpdateKeyMetadataInput) (*models.Key, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := kmsValidator.Struct(input)
	if err != nil {
		lFunc.Errorf("UpdateKeyMetadataInput struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	key, err := svc.GetKey(ctx, services.GetKeyInput{
		Identifier: input.ID,
	})
	if err != nil {
		lFunc.Errorf("something went wrong while checking if key '%s' exists in storage engine: %s", input.ID, err)
		return nil, err
	}

	updatedMetadata, err := chelpers.ApplyPatches[map[string]any](key.Metadata, input.Patches)
	if err != nil {
		lFunc.Errorf("failed to apply patches to metadata for key '%s': %v", input.ID, err)
		return nil, err
	}

	key.Metadata = *updatedMetadata

	updatedKey, err := svc.kmsStorage.Update(ctx, key)
	if err != nil {
		lFunc.Errorf("failed to update key metadata: %s", err)
		return nil, err
	}

	return updatedKey, nil
}

func (svc *KMSServiceBackend) UpdateKeyAliases(ctx context.Context, input services.UpdateKeyAliasesInput) (*models.Key, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := kmsValidator.Struct(input)
	if err != nil {
		lFunc.Errorf("UpdateKeyAliasesInput struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	key, err := svc.GetKey(ctx, services.GetKeyInput{
		Identifier: input.ID,
	})
	if err != nil {
		lFunc.Errorf("something went wrong while checking if key '%s' exists in storage engine: %s", input.ID, err)
		return nil, err
	}

	for _, patch := range input.Patches {
		if patch.Op == models.PatchAdd || patch.Op == models.PatchReplace {
			alias, ok := patch.Value.(string)
			if !ok {
				lFunc.Errorf("invalid alias value type for key '%s'", input.ID)
				return nil, fmt.Errorf("invalid alias value type")
			}

			// An identifier shaped like an id, a digest or a pkcs11 URI is read as that (see GetKey), so such
			// an alias would never resolve to this key.
			if chelpers.IsKeyUUID(alias) || chelpers.IsKeyDigest(alias) || strings.HasPrefix(alias, "pkcs11:") {
				lFunc.Errorf("alias '%s' has the shape of a key id, a digest or a pkcs11 URI", alias)
				return nil, errs.ErrKeyAliasReservedFormat
			}

			// Aliases are unique (C2): an alias another key has would make both ambiguous.
			holders, err := svc.kmsStorage.SelectByAlias(ctx, alias)
			if err != nil {
				lFunc.Errorf("failed to check if alias exists for key '%s': %v", input.ID, err)
				return nil, err
			}
			if slices.ContainsFunc(holders, func(k *models.Key) bool { return k.ID != key.ID }) {
				lFunc.Errorf("alias '%s' is used by another key", alias)
				return nil, errs.ErrKeyAliasExists
			}
		}
	}

	updatedAliases, err := chelpers.ApplyPatches[[]string](key.Aliases, input.Patches)
	if err != nil {
		lFunc.Errorf("failed to apply patches to aliases for key '%s': %v", input.ID, err)
		return nil, err
	}

	key.Aliases = *updatedAliases

	updatedKey, err := svc.kmsStorage.Update(ctx, key)
	if err != nil {
		lFunc.Errorf("failed to update key metadata: %s", err)
		return nil, err
	}

	return updatedKey, nil
}

func (svc *KMSServiceBackend) UpdateKeyName(ctx context.Context, input services.UpdateKeyNameInput) (*models.Key, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := kmsValidator.Struct(input)
	if err != nil {
		lFunc.Errorf("UpdateKeyNameInput struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	key, err := svc.GetKey(ctx, services.GetKeyInput{
		Identifier: input.ID,
	})
	if err != nil {
		lFunc.Errorf("something went wrong while checking if key '%s' exists in storage engine: %s", input.ID, err)
		return nil, err
	}

	key.Name = keyName(input.Name, key.ID)
	if err := svc.checkNameFree(ctx, lFunc, key.Name, key.ID); err != nil {
		return nil, err
	}
	updatedKey, err := svc.kmsStorage.Update(ctx, key)
	if err != nil {
		lFunc.Errorf("failed to update key name: %s", err)
		return nil, err
	}

	return updatedKey, nil
}

func (svc *KMSServiceBackend) UpdateKeyTags(ctx context.Context, input services.UpdateKeyTagsInput) (*models.Key, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := kmsValidator.Struct(input)
	if err != nil {
		lFunc.Errorf("UpdateKeyTagsInput struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	key, err := svc.GetKey(ctx, services.GetKeyInput{
		Identifier: input.ID,
	})
	if err != nil {
		lFunc.Errorf("something went wrong while checking if key '%s' exists in storage engine: %s", input.ID, err)
		return nil, err
	}

	key.Tags = input.Tags
	updatedKey, err := svc.kmsStorage.Update(ctx, key)
	if err != nil {
		lFunc.Errorf("failed to update key tags: %s", err)
		return nil, err
	}

	return updatedKey, nil
}
