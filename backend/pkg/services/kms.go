package services

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-playground/validator/v10"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/cryptoengines"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/storage"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/errs"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
	"github.com/lamassuiot/lamassuiot/v4/engines/crypto/software"
	"github.com/sirupsen/logrus"
)

type KMSMiddleware func(services.KMSService) services.KMSService

type Engine struct {
	Default bool
	Service cryptoengines.CryptoEngine
}

type KMSServiceBackend struct {
	service               services.KMSService
	kmsStorage            storage.KMSKeysRepo
	cryptoEngines         map[string]*cryptoengines.CryptoEngine
	defaultCryptoEngine   *cryptoengines.CryptoEngine
	defaultCryptoEngineID string
	logger                *logrus.Entry
}

type KMSServiceBuilder struct {
	Logger        *logrus.Entry
	CryptoEngines map[string]*Engine
	KMSStorage    storage.KMSKeysRepo
}

var kmsValidator *validator.Validate

func NewKMSService(builder KMSServiceBuilder) (services.KMSService, error) {
	kmsValidator = validator.New()

	engines := map[string]*cryptoengines.CryptoEngine{}
	var defaultCryptoEngine *cryptoengines.CryptoEngine
	var defaultCryptoEngineID string

	for engineID, engineInstance := range builder.CryptoEngines {
		engines[engineID] = &engineInstance.Service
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
		defaultCryptoEngine:   defaultCryptoEngine,
		defaultCryptoEngineID: defaultCryptoEngineID,
		kmsStorage:            builder.KMSStorage,
		logger:                builder.Logger,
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

// Helper to build pkcs11 id format
func buildPKCS11ID(engineID, keyID, keyType string) string {
	return "pkcs11:token-id=" + engineID + ";id=" + keyID + ";type=" + keyType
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

// Helper to get engine and signer
func (svc *KMSServiceBackend) getEngineAndSigner(ctx context.Context, engineID, keyID string) (*cryptoengines.CryptoEngine, crypto.Signer, error) {
	engine, ok := svc.cryptoEngines[engineID]
	if !ok {
		return nil, nil, errors.New("engine not found")
	}

	engineInstance := *engine

	signer, err := engineInstance.GetPrivateKeyByID(ctx, keyID)
	if err != nil || signer == nil {
		return nil, nil, errors.New("could not get signing key")
	}
	return engine, signer, nil
}

// Common setup for KMS operations (SignMessage and VerifySignature)
type kmsOperationSetup struct {
	Hash   crypto.Hash
	IsRSA  bool
	IsPSS  bool
	Signer crypto.Signer
	Engine *cryptoengines.CryptoEngine
}

func (svc *KMSServiceBackend) initKMSKeyOperation(ctx context.Context, identifier, algorithm string, operationName string, input any) (*kmsOperationSetup, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	// Validate input struct
	err := kmsValidator.Struct(input)
	if err != nil {
		lFunc.Errorf("%s struct validation error: %s", operationName, err)
		return nil, errs.ErrValidateBadRequest
	}

	key, err := svc.GetKey(ctx, services.GetKeyInput{
		Identifier: identifier,
	})
	if err != nil {
		return nil, err
	}

	// Parse algorithm
	hash, isRSA, isPSS, err := parseAlgorithm(algorithm)
	if err != nil {
		return nil, err
	}

	// Get engine and signer
	engine, signer, err := svc.getEngineAndSigner(ctx, key.EngineID, key.KeyID)
	if err != nil {
		return nil, err
	}

	return &kmsOperationSetup{
		Hash:   hash,
		IsRSA:  isRSA,
		IsPSS:  isPSS,
		Signer: signer,
		Engine: engine,
	}, nil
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

	// A PKCS#11 URI carries the engine in token-id, an id names a single row and an alias is unique across
	// engines, so each addresses a single key. A bare digest or keyID is only a search: it resolves while one
	// engine holds it and is rejected once several do, rather than silently picking a copy.
	if strings.HasPrefix(input.Identifier, "pkcs11:") {
		lFunc.Debugf("checking if Key '%s' exists via PKCS11URI", input.Identifier)
		engineID, keyID, _, err := parsePKCS11ID(input.Identifier)
		if err != nil {
			lFunc.Errorf("failed to parse PKCS11 ID: %s", err)
			return nil, errs.ErrValidateBadRequest
		}

		exists, key, err := svc.kmsStorage.SelectExistsByKeyID(ctx, keyID, engineID)
		if err != nil {
			lFunc.Errorf("something went wrong while checking if key '%s' exists in engine '%s': %s", keyID, engineID, err)
			return nil, err
		}

		if !exists {
			lFunc.Infof("key %s can not be found in engine %s", keyID, engineID)
			return nil, errs.ErrKeyNotFound
		}

		return key, nil
	}

	// What is left is looked up as, in this order: the id of a key, the digest of its public key, its name in
	// its engine (the key_id) and an alias. Each step precedes the next so that an alias never shadows the key
	// whose id, digest or name it happens to match. An id and a digest are not looked up as an alias: an alias
	// stored before aliases of these shapes were refused would otherwise answer for a key that does not exist.
	isID := chelpers.IsKeyUUID(input.Identifier)
	isDigest := chelpers.IsKeyDigest(input.Identifier)

	if isID {
		lFunc.Debugf("checking if Key '%s' exists via ID", input.Identifier)
		exists, key, err := svc.kmsStorage.SelectExistsByID(ctx, strings.ToLower(input.Identifier))
		if err != nil {
			lFunc.Errorf("something went wrong while checking if key '%s' exists in storage engine: %s", input.Identifier, err)
			return nil, err
		}
		if exists {
			return key, nil
		}
	}

	if isDigest {
		lFunc.Debugf("checking if Key '%s' exists via digest", input.Identifier)
		copies, err := svc.kmsStorage.SelectByDigest(ctx, strings.ToLower(input.Identifier))
		if err != nil {
			lFunc.Errorf("something went wrong while checking if digest '%s' exists in storage engine: %s", input.Identifier, err)
			return nil, err
		}
		if len(copies) > 0 {
			return singleCopy(lFunc, input.Identifier, copies)
		}
	}

	lFunc.Debugf("checking if Key '%s' exists via KeyID", input.Identifier)
	copies, err := svc.kmsStorage.SelectByKeyID(ctx, input.Identifier)
	if err != nil {
		lFunc.Errorf("something went wrong while checking if key '%s' exists in storage engine: %s", input.Identifier, err)
		return nil, err
	}

	if len(copies) > 0 {
		return singleCopy(lFunc, input.Identifier, copies)
	}

	if isID || isDigest {
		lFunc.Infof("key %s can not be found in storage engine via id, digest or keyID", input.Identifier)
		return nil, errs.ErrKeyNotFound
	}

	lFunc.Debugf("checking if Key '%s' exists via Alias", input.Identifier)
	exists, key, err := svc.kmsStorage.SelectExistsByAlias(ctx, input.Identifier)
	if err != nil {
		lFunc.Errorf("something went wrong while checking if alias '%s' exists in storage engine: %s", input.Identifier, err)
		return nil, err
	}

	if !exists {
		lFunc.Infof("key %s can not be found in storage engine via keyID or alias", input.Identifier)
		return nil, errs.ErrKeyNotFound
	}

	return key, nil
}

// singleCopy returns the key an identifier found in the storage. The same digest or keyID can live in several
// engines at once, and then it does not address a single key: the caller must say which, rather than have a
// copy picked silently.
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

	// Every copy of the key carries the digest of its public key, whatever name its engine holds it under: a key of a
	// CA imported before the KMS keeps its SKI until it is normalized.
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

	keys := []*models.Key{}
	for _, k := range copies {
		if k.EngineID == input.EngineID {
			keys = append(keys, k)
		}
	}
	return keys, nil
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
	algorithms := []string{"RSA", "ECDSA", "Ed25519"}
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

	var engine *cryptoengines.CryptoEngine
	engineID := ""
	var ok bool

	if input.EngineID == "" {
		engine, ok = svc.cryptoEngines[svc.defaultCryptoEngineID]
		engineID = svc.defaultCryptoEngineID
	} else {
		engine, ok = svc.cryptoEngines[input.EngineID]
		engineID = input.EngineID
	}

	if !ok {
		lFunc.Errorf("engine with id %s not found", engineID)
		return nil, fmt.Errorf("crypto engine not found")
	}

	engineInstance := *engine

	var (
		keyID  string
		signer crypto.Signer
	)

	err = svc.checkKeySpecEngineCompliance(input.Algorithm, input.Size, engineInstance)
	if err != nil {
		lFunc.Errorf("key spec (type and size) is not compliant with the selected engine: %s", err)
		return nil, err
	}

	switch input.Algorithm {
	case "RSA":
		bits := input.Size
		keyID, signer, err = engineInstance.CreateRSAPrivateKey(ctx, bits)
		if err != nil {
			lFunc.Errorf("error creating RSA private key: %s", err)
			return nil, errors.New("failed to create RSA private key")
		}
	case "ECDSA":
		var curve elliptic.Curve
		switch input.Size {
		case 224:
			curve = elliptic.P224()
		case 256:
			curve = elliptic.P256()
		case 384:
			curve = elliptic.P384()
		case 521:
			curve = elliptic.P521()
		default:
			lFunc.Error("invalid ECDSA key size")
			return nil, errors.New("invalid ECDSA key size")
		}
		keyID, signer, err = engineInstance.CreateECDSAPrivateKey(ctx, curve)
		if err != nil {
			lFunc.Errorf("error creating ECDSA private key: %s", err)
			return nil, err
		}
	default:
		lFunc.Errorf("unsupported algorithm: %s", input.Algorithm)
		return nil, errors.New("unknown or unsupported algorithm")
	}

	publicKey := signer.Public()
	pubBytes, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		lFunc.Errorf("marshal public key error: %s", err)
		return nil, errors.New("failed to marshal public key")
	}

	pemBlock := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubBytes})
	base64PEM := base64.StdEncoding.EncodeToString(pemBlock)

	// Initialize tags and metadata with defaults if not provided
	tags := input.Tags
	if tags == nil {
		tags = []string{}
	}

	metadata := input.Metadata
	if metadata == nil {
		metadata = map[string]any{}
	}

	kmsKey := models.Key{
		PKCS11URI:     buildPKCS11ID(engineID, keyID, "private"),
		KeyID:         keyID,
		EngineID:      engineID,
		Name:          input.Name,
		Aliases:       []string{},
		HasPrivateKey: true,
		Algorithm:     input.Algorithm,
		Size:          input.Size,
		PublicKey:     base64PEM,
		CreationTS:    time.Now(),
		Tags:          tags,
		Metadata:      metadata,
	}

	return svc.kmsStorage.Insert(ctx, &kmsKey)
}

func (svc *KMSServiceBackend) ImportKey(ctx context.Context, input services.ImportKeyInput) (*models.Key, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := kmsValidator.Struct(input)
	if err != nil {
		lFunc.Errorf("ImportKeyInput struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	// Check if EngineID is provided, otherwise use default
	var engine *cryptoengines.CryptoEngine
	engineID := ""
	var ok bool

	if input.EngineID == "" {
		engine, ok = svc.cryptoEngines[svc.defaultCryptoEngineID]
		engineID = svc.defaultCryptoEngineID
	} else {
		engine, ok = svc.cryptoEngines[input.EngineID]
		engineID = input.EngineID
	}

	if !ok {
		lFunc.Errorf("engine with id %s not found", engineID)
		return nil, fmt.Errorf("crypto engine not found")
	}

	engineInstance := *engine

	var publicKey crypto.PublicKey
	switch k := input.PrivateKey.(type) {
	case *rsa.PrivateKey:
		publicKey = &k.PublicKey
	case *ecdsa.PrivateKey:
		publicKey = &k.PublicKey
	default:
		lFunc.Errorf("unsupported private key type")
		return nil, errors.New("unsupported private key type")
	}

	// The engine stores a public key once: a row of this engine may already carry it. Every engine names an imported
	// key after its digest, so a row under another name (a key of a CA imported before the KMS, held under its SKI) is
	// refused before anything is written to the engine. A row named by the digest is the same key when the engine holds
	// it; otherwise it has the public key only (the key of a deleted CA) or the engine lost its key, and the imported
	// private key is added to it.
	// An import needs only the global create permission, so the caller gets that row, or the name of a row under another
	// name, without read or update on it. This is accepted: only who holds the private key gets here, and they can already
	// sign with it outside Lamassu (RFC-008, section 7).
	// The errors of the storage and of the engine are logged, not returned: their text can carry hosts, URLs or ARNs.
	existing, err := svc.rowOfPublicKey(ctx, publicKey, engineID)
	if err != nil {
		lFunc.Errorf("could not look up the public key of the imported key: %s", err)
		return nil, errors.New("could not look up the public key of the imported key")
	}
	if existing != nil && existing.KeyID != existing.Digest {
		lFunc.Infof("engine %s already stores this public key as key %s", engineID, existing.KeyID)
		return nil, fmt.Errorf("%w: engine %s stores this public key as key %s", errs.ErrKeyAlreadyExists, engineID, existing.KeyID)
	}
	if existing != nil && existing.HasPrivateKey {
		held, err := engineHolds(ctx, engineInstance, existing.KeyID)
		if err != nil {
			lFunc.Errorf("could not tell whether engine %s holds key %s: %s", engineID, existing.KeyID, err)
			return nil, errors.New("could not tell whether the crypto engine already holds the key")
		}
		if held {
			lFunc.Infof("engine %s already holds this key as %s", engineID, existing.KeyID)
			return nil, errs.ErrKeyAlreadyExists
		}
	}

	var (
		keyID     string
		signer    crypto.Signer
		algorithm string
		size      int
	)

	switch k := input.PrivateKey.(type) {
	case *rsa.PrivateKey:
		size = k.N.BitLen()
		algorithm = "RSA"

		err = svc.checkKeySpecEngineCompliance(algorithm, size, engineInstance)
		if err != nil {
			lFunc.Errorf("key spec (type and size) is not compliant with the selected engine: %s", err)
			return nil, err
		}

		keyID, signer, err = engineInstance.ImportRSAPrivateKey(ctx, k)
	case *ecdsa.PrivateKey:
		size = k.Params().BitSize
		algorithm = "ECDSA"

		err = svc.checkKeySpecEngineCompliance(algorithm, size, engineInstance)
		if err != nil {
			lFunc.Errorf("key spec (type and size) is not compliant with the selected engine: %s", err)
			return nil, err
		}

		keyID, signer, err = engineInstance.ImportECDSAPrivateKey(ctx, k)
	default:
		lFunc.Errorf("unsupported private key type")
		return nil, errors.New("unsupported private key type")
	}
	if err != nil {
		lFunc.Errorf("failed to import private key: %s", err)
		return nil, errors.New("failed to import private key")
	}

	if existing != nil {
		return svc.addPrivateKeyToRow(ctx, lFunc, existing, input.Name)
	}

	pubBytes, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		lFunc.Errorf("failed to marshal public key: %s", err)
		return nil, errors.New("failed to marshal public key")
	}

	pemBlockPub := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubBytes})
	base64PEM := base64.StdEncoding.EncodeToString(pemBlockPub)

	// Initialize tags and metadata with defaults if not provided
	tags := input.Tags
	if tags == nil {
		tags = []string{}
	}

	metadata := input.Metadata
	if metadata == nil {
		metadata = map[string]any{}
	}

	kmsKey := models.Key{
		PKCS11URI:     buildPKCS11ID(engineID, keyID, "private"),
		KeyID:         keyID,
		EngineID:      engineID,
		Name:          input.Name,
		Aliases:       []string{},
		HasPrivateKey: true,
		Algorithm:     algorithm,
		Size:          size,
		PublicKey:     base64PEM,
		CreationTS:    time.Now(),
		Tags:          tags,
		Metadata:      metadata,
	}

	return svc.kmsStorage.Insert(ctx, &kmsKey)
}

// engineHolds reports whether the engine holds a key under that name. Failing to read it is not proof that the key is
// gone (an HSM session that dropped, a throttled vault): the list of the keys of the engine settles it, and when that
// fails too the answer is unknown.
func engineHolds(ctx context.Context, engine cryptoengines.CryptoEngine, keyID string) (bool, error) {
	if _, err := engine.GetPrivateKeyByID(ctx, keyID); err == nil {
		return true, nil
	}
	ids, err := engine.ListPrivateKeyIDs(ctx)
	if err != nil {
		return false, err
	}
	return slices.Contains(ids, keyID), nil
}

// rowOfPublicKey returns the row of the engine that carries the public key, or nil.
func (svc *KMSServiceBackend) rowOfPublicKey(ctx context.Context, publicKey crypto.PublicKey, engineID string) (*models.Key, error) {
	digest, err := chelpers.PublicKeyDigest(publicKey)
	if err != nil {
		return nil, err
	}
	copies, err := svc.kmsStorage.SelectByDigest(ctx, digest)
	if err != nil {
		return nil, err
	}
	for _, k := range copies {
		if k.EngineID == engineID {
			return k, nil
		}
	}
	return nil, nil
}

// addPrivateKeyToRow records the private key just imported in the row that already carries its public key under the
// same name, one whose key the engine did not hold. The row was read before the import, so only the private key and an
// empty name are written: what was saved in the row meanwhile is kept.
func (svc *KMSServiceBackend) addPrivateKeyToRow(ctx context.Context, lFunc *logrus.Entry, row *models.Key, name string) (*models.Key, error) {
	updated, err := svc.kmsStorage.RecordPrivateKey(ctx, row.KeyID, row.EngineID, name)
	if errors.Is(err, errs.ErrKeyNotFound) {
		lFunc.Errorf("key %s of engine %s was deleted while its private key was imported", row.KeyID, row.EngineID)
		return nil, err
	}
	if err != nil {
		lFunc.Errorf("could not record the private key of key %s of engine %s: %s", row.KeyID, row.EngineID, err)
		return nil, errors.New("could not record the imported private key")
	}
	updated.PKCS11URI = buildPKCS11ID(row.EngineID, row.KeyID, "private")
	lFunc.Infof("key %s of engine %s now holds the imported private key", row.KeyID, row.EngineID)
	return updated, nil
}

func (svc *KMSServiceBackend) checkKeySpecEngineCompliance(keyType string, size int, engine cryptoengines.CryptoEngine) error {
	engineConfig := engine.GetEngineConfig()
	for _, spec := range engineConfig.SupportedKeyTypes {
		if spec.Type.String() == keyType {
			if slices.Contains(spec.Sizes, size) {
				return nil
			} else {
				return fmt.Errorf("key size %d is not supported for key type %s in engine %s", size, keyType, engineConfig.Provider)
			}
		}
	}

	return fmt.Errorf("key type %s is not supported in engine %s", keyType, engineConfig.Provider)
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

			// Check for duplicate aliases
			exist, _, err := svc.kmsStorage.SelectExistsByAlias(ctx, alias)
			if err != nil {
				lFunc.Errorf("failed to check if alias exists for key '%s': %v", input.ID, err)
				return nil, err
			}

			if exist {
				lFunc.Errorf("duplicate alias '%s' found for key '%s'", alias, input.ID)
				return nil, fmt.Errorf("duplicate alias found")
			}

			// A keyID wins over an alias when resolving an identifier, so an alias that
			// matches one would never resolve to this key.
			shadowed, err := svc.kmsStorage.SelectByKeyID(ctx, alias)
			if err != nil {
				lFunc.Errorf("failed to check if alias '%s' collides with a keyID: %v", alias, err)
				return nil, err
			}

			if len(shadowed) > 0 {
				lFunc.Errorf("alias '%s' collides with an existing keyID", alias)
				return nil, errs.ErrKeyAliasCollidesWithKeyID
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

	key.Name = input.Name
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

func (svc *KMSServiceBackend) DeleteKeyByID(ctx context.Context, input services.GetKeyInput) error {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := kmsValidator.Struct(input)
	if err != nil {
		lFunc.Errorf("DeleteKeyByID struct validation error: %s", err)
		return errs.ErrValidateBadRequest
	}

	key, err := svc.GetKey(ctx, services.GetKeyInput{
		Identifier: input.Identifier,
	})
	if err != nil {
		lFunc.Errorf("something went wrong while checking if key '%s' exists in storage engine: %s", input.Identifier, err)
		return err
	}

	engine, ok := svc.cryptoEngines[key.EngineID]
	if !ok {
		return fmt.Errorf("engine with id %s not found", key.EngineID)
	}
	engineInstance := *engine

	_, err = engineInstance.GetPrivateKeyByID(ctx, key.KeyID)
	if err != nil {
		lFunc.Errorf("could not get key from engine: %s", err)
		return fmt.Errorf("key not found")
	}

	// The engine copy is only deleted once the row is: a key a certificate references keeps both.
	lFunc.Debugf("deleting key %s (engine %s)", key.KeyID, key.EngineID)
	err = svc.kmsStorage.DeleteWith(ctx, key.KeyID, key.EngineID, func() error {
		return engineInstance.DeleteKey(ctx, key.KeyID)
	})
	if errors.Is(err, errs.ErrKeyInUse) {
		lFunc.Infof("key %s (engine %s) is in use, not deleting it", key.KeyID, key.EngineID)
		return errs.ErrKeyInUse
	}
	if err != nil {
		lFunc.Errorf("delete key error: %s", err)
		return fmt.Errorf("failed to delete key: %w", err)
	}

	lFunc.Infof("key %s deleted successfully", key.KeyID)

	return nil
}

func (svc *KMSServiceBackend) SignMessage(ctx context.Context, input services.SignMessageInput) (*models.MessageSignature, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	// Setup common KMS operation components
	setup, err := svc.initKMSKeyOperation(ctx, input.Identifier, input.Algorithm, "SignMessage", input)
	if err != nil {
		return nil, err
	}

	digest, err := calculateDigest(setup.Hash, input.MessageType, input.Message)
	if err != nil {
		lFunc.Errorf("calculate digest error: %s", err)
		return nil, err
	}

	entropy := software.NewLamassuEntropy(ctx)

	var signature []byte
	if setup.IsRSA {
		if digest == nil {
			return nil, errors.New("digest is nil")
		}
		if setup.IsPSS {
			opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: setup.Hash}
			signature, err = setup.Signer.Sign(entropy, digest, opts)
			if err != nil {
				lFunc.Errorf("RSA-PSS Sign error: %s", err)
				return nil, err
			}
		} else {
			signature, err = setup.Signer.Sign(entropy, digest, setup.Hash)
			if err != nil {
				lFunc.Errorf("RSA Sign error: %s", err)
				return nil, err
			}
		}
	} else {
		if digest == nil {
			return nil, errors.New("digest is nil")
		}

		signature, err = setup.Signer.Sign(entropy, digest, setup.Hash)
		if err != nil {
			lFunc.Errorf("ECDSA Sign error: %s", err)
			return nil, err
		}
	}

	return &models.MessageSignature{
		Signature: signature,
	}, nil
}

func (svc *KMSServiceBackend) VerifySignature(ctx context.Context, input services.VerifySignInput) (*models.MessageValidation, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	// Setup common KMS operation components
	setup, err := svc.initKMSKeyOperation(ctx, input.Identifier, input.Algorithm, "VerifySignature", input)
	if err != nil {
		return nil, err
	}

	publicKey := setup.Signer.Public()

	digest, err := calculateDigest(setup.Hash, input.MessageType, input.Message)
	if err != nil {
		lFunc.Errorf("calculate digest error: %s", err)
		return nil, err
	}

	if setup.IsRSA {
		pub, ok := publicKey.(*rsa.PublicKey)
		if !ok {
			return nil, errors.New("key is not RSA key")
		}
		if setup.IsPSS {
			opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: setup.Hash}
			err = rsa.VerifyPSS(pub, setup.Hash, digest, input.Signature, opts)
			if err != nil {
				lFunc.Errorf("RSA-PSS verify error: %s", err)
				return &models.MessageValidation{
					Valid: false,
				}, nil
			}
			return &models.MessageValidation{
				Valid: true,
			}, nil
		} else {
			err = rsa.VerifyPKCS1v15(pub, setup.Hash, digest, input.Signature)
			if err != nil {
				lFunc.Errorf("RSA verify error: %s", err)
				return &models.MessageValidation{
					Valid: false,
				}, nil
			}
			return &models.MessageValidation{
				Valid: true,
			}, nil
		}
	} else {
		pub, ok := publicKey.(*ecdsa.PublicKey)
		if !ok {
			return nil, errors.New("key is not ECDSA key")
		}
		if !ecdsa.VerifyASN1(pub, digest, input.Signature) {
			return &models.MessageValidation{
				Valid: false,
			}, nil
		}
		return &models.MessageValidation{
			Valid: true,
		}, nil
	}
}
