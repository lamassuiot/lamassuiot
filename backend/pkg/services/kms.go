package services

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	circlSign "cloudflare/circl/sign"
	"cloudflare/circl/sign/slhdsa"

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
	case "MLDSA_44_PURE", "MLDSA_65_PURE", "MLDSA_87_PURE", "Ed25519_PURE", "SLHDSA_PURE",
		"COMPOSITE_MLDSA_RSA_PURE", "COMPOSITE_MLDSA_ECDSA_PURE", "COMPOSITE_MLDSA_ED25519_PURE":
		isRSA = false
	default:
		err = errors.New("unsupported algorithm")
	}
	return
}

func compositeKeyType(algorithm *x509.CompositeAlgorithm) (string, bool) {
	switch algorithm {
	case x509.MLDSA44_RSA2048_PSS_SHA256,
		x509.MLDSA44_RSA2048_PKCS15_SHA256,
		x509.MLDSA65_RSA3072_PSS_SHA512,
		x509.MLDSA65_RSA3072_PKCS15_SHA512,
		x509.MLDSA65_RSA4096_PSS_SHA512,
		x509.MLDSA65_RSA4096_PKCS15_SHA512,
		x509.MLDSA87_RSA3072_PSS_SHA512,
		x509.MLDSA87_RSA4096_PSS_SHA512:
		return x509.CompositeMLDSARSA.String(), true
	case x509.MLDSA44_ECDSA_P256_SHA256,
		x509.MLDSA65_ECDSA_P256_SHA512,
		x509.MLDSA65_ECDSA_P384_SHA512,
		x509.MLDSA87_ECDSA_P384_SHA512,
		x509.MLDSA87_ECDSA_P521_SHA512:
		return x509.CompositeMLDSAECDSA.String(), true
	case x509.MLDSA44_Ed25519_SHA512,
		x509.MLDSA65_Ed25519_SHA512:
		return x509.CompositeMLDSAEd25519.String(), true
	default:
		return "", false
	}
}

func compositeVariant(algorithm *x509.CompositeAlgorithm) (int, bool) {
	for i, candidate := range x509.CompositeAlgorithms {
		if candidate == algorithm {
			return i + 1, true
		}
	}
	return 0, false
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

	if isKEMKey(key) {
		lFunc.Errorf("%s is not supported by %s keys", operationName, key.Algorithm)
		return nil, errs.ErrValidateBadRequest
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

	// A key is identified by (key_id, engine_id). A PKCS#11 URI carries the engine in
	// token-id and an alias is unique across engines, so both address a single key. A bare
	// keyID is only a search: it resolves while one engine holds it and is rejected once
	// several do, rather than silently picking a copy.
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

	// A keyID takes precedence over an alias, so an alias can never shadow the key whose
	// keyID it happens to match.
	lFunc.Debugf("checking if Key '%s' exists via KeyID", input.Identifier)
	copies, err := svc.kmsStorage.SelectByKeyID(ctx, input.Identifier)
	if err != nil {
		lFunc.Errorf("something went wrong while checking if key '%s' exists in storage engine: %s", input.Identifier, err)
		return nil, err
	}

	if len(copies) == 1 {
		return copies[0], nil
	}

	if len(copies) > 1 {
		engineIDs := make([]string, len(copies))
		for i, k := range copies {
			engineIDs[i] = k.EngineID
		}
		lFunc.Infof("keyID %s is held by engines %v; an engine must be specified", input.Identifier, engineIDs)
		return nil, errs.ErrKeyEngineRequired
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
		keyID        string
		signer       crypto.Signer
		decapsulator crypto.Decapsulator
	)

	switch input.Algorithm {
	case "RSA":
		if input.Size == 0 {
			lFunc.Error("size is required for RSA keys")
			return nil, errs.ErrValidateBadRequest
		}
		err = svc.checkKeySpecEngineCompliance(input.Algorithm, input.Size, engineInstance)
		if err != nil {
			lFunc.Errorf("key spec (type and size) is not compliant with the selected engine: %s", err)
			return nil, err
		}
		keyID, signer, err = engineInstance.CreateRSAPrivateKey(ctx, input.Size)
		if err != nil {
			lFunc.Errorf("error creating RSA private key: %s", err)
			return nil, errors.New("failed to create RSA private key")
		}
	case "ECDSA":
		if input.Size == 0 {
			lFunc.Error("size is required for ECDSA keys")
			return nil, errs.ErrValidateBadRequest
		}
		err = svc.checkKeySpecEngineCompliance(input.Algorithm, input.Size, engineInstance)
		if err != nil {
			lFunc.Errorf("key spec (type and size) is not compliant with the selected engine: %s", err)
			return nil, err
		}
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
	case "ML-DSA":
		if input.Size != 44 && input.Size != 65 && input.Size != 87 {
			lFunc.Error("invalid MLDSA key size")
			return nil, errors.New("invalid MLDSA key size")
		}
		err = svc.checkKeySpecEngineCompliance(input.Algorithm, input.Size, engineInstance)
		if err != nil {
			lFunc.Errorf("key spec (type and size) is not compliant with the selected engine: %s", err)
			return nil, err
		}
		keyID, signer, err = engineInstance.CreateMLDSAPrivateKey(ctx, input.Size)
		if err != nil {
			lFunc.Errorf("error creating ML-DSA private key: %s", err)
			return nil, err
		}
	case "SLH-DSA":
		validParams := []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
		if !slices.Contains(validParams, input.Size) {
			lFunc.Error("invalid SLH-DSA parameter set")
			return nil, errors.New("invalid SLH-DSA parameter set (use 1-12)")
		}
		err = svc.checkKeySpecEngineCompliance(input.Algorithm, input.Size, engineInstance)
		if err != nil {
			lFunc.Errorf("key spec (type and size) is not compliant with the selected engine: %s", err)
			return nil, err
		}
		keyID, signer, err = engineInstance.CreateSLHDSAPrivateKey(ctx, input.Size)
		if err != nil {
			lFunc.Errorf("error creating SLH-DSA private key: %s", err)
			return nil, err
		}
	case "Composite-ML-DSA-RSA", "Composite-ML-DSA-ECDSA", "Composite-ML-DSA-Ed25519":
		if input.Size < 1 || input.Size > len(x509.CompositeAlgorithms) {
			lFunc.Error("invalid Composite-ML-DSA variant")
			return nil, fmt.Errorf("invalid Composite-ML-DSA variant (use 1-%d)", len(x509.CompositeAlgorithms))
		}
		variantKeyType, ok := compositeKeyType(x509.CompositeAlgorithms[input.Size-1])
		if !ok || variantKeyType != input.Algorithm {
			return nil, fmt.Errorf("composite variant %d is not valid for key type %s", input.Size, input.Algorithm)
		}
		err = svc.checkKeySpecEngineCompliance(input.Algorithm, input.Size, engineInstance)
		if err != nil {
			lFunc.Errorf("key spec (type and size) is not compliant with the selected engine: %s", err)
			return nil, err
		}
		keyID, signer, err = engineInstance.CreateCompositeMLDSARSAPrivateKey(ctx, input.Size)
		if err != nil {
			lFunc.Errorf("error creating %s private key: %s", input.Algorithm, err)
			return nil, err
		}
	case "Ed25519":
		input.Size = ed25519.PublicKeySize * 8
		err = svc.checkKeySpecEngineCompliance(input.Algorithm, input.Size, engineInstance)
		if err != nil {
			lFunc.Errorf("key spec (type and size) is not compliant with the selected engine: %s", err)
			return nil, err
		}
		keyID, signer, err = engineInstance.CreateEd25519PrivateKey()
		if err != nil {
			lFunc.Errorf("error creating Ed25519 private key: %s", err)
			return nil, err
		}
	case "ML-KEM":
		if input.Size != 768 && input.Size != 1024 {
			lFunc.Error("invalid ML-KEM key size")
			return nil, errors.New("invalid ML-KEM key size (use 768 or 1024)")
		}
		err = svc.checkKeySpecEngineCompliance(input.Algorithm, input.Size, engineInstance)
		if err != nil {
			lFunc.Errorf("key spec (type and size) is not compliant with the selected engine: %s", err)
			return nil, err
		}
		keyID, decapsulator, err = engineInstance.CreateMLKEMDecapsulationKey(ctx, input.Size)
		if err != nil {
			lFunc.Errorf("error creating ML-KEM decapsulation key: %s", err)
			return nil, err
		}
	default:
		lFunc.Errorf("unsupported algorithm: %s", input.Algorithm)
		return nil, errors.New("unknown or unsupported algorithm")
	}

	pubBytes, err := x509.MarshalPKIXPublicKey(keyPublicKey(signer, decapsulator))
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

	var (
		keyID        string
		signer       crypto.Signer
		decapsulator crypto.Decapsulator
		algorithm    string
		size         int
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
	case ed25519.PrivateKey:
		size = 256
		algorithm = "Ed25519"
		keyID, signer, err = engineInstance.ImportEd25519PrivateKey(k)
	case *mldsa.PrivateKey:
		switch k.PublicKey().Parameters().String() {
		case "ML-DSA-44":
			size = 44
		case "ML-DSA-65":
			size = 65
		case "ML-DSA-87":
			size = 87
		}

		algorithm = "ML-DSA"
		err = svc.checkKeySpecEngineCompliance(algorithm, size, engineInstance)
		if err != nil {
			lFunc.Errorf("key spec (type and size) is not compliant with the selected engine: %s", err)
			return nil, err
		}
		keyID, signer, err = engineInstance.ImportMLDSAPrivateKey(k)
	case circlSign.PrivateKey:
		schemeName := k.Scheme().Name()

		if strings.HasPrefix(schemeName, "SLH-DSA-") {
			algorithm = "SLH-DSA"
			id, idErr := slhdsa.IDByName(schemeName)
			if idErr != nil {
				lFunc.Errorf("unsupported SLH-DSA scheme: %s", schemeName)
				return nil, fmt.Errorf("unsupported SLH-DSA scheme: %s", schemeName)
			}
			size = int(id)

			err = svc.checkKeySpecEngineCompliance(algorithm, size, engineInstance)
			if err != nil {
				lFunc.Errorf("key spec (type and size) is not compliant with the selected engine: %s", err)
				return nil, err
			}
			keyID, signer, err = engineInstance.ImportSLHDSAPrivateKey(k)
		} else {
			lFunc.Errorf("unsupported circlSign key scheme: %s", schemeName)
			return nil, fmt.Errorf("unsupported circlSign key scheme: %s", schemeName)
		}
	case *x509.CompositePrivateKey:
		alg := k.Algorithm()
		var ok bool
		algorithm, ok = compositeKeyType(alg)
		if !ok {
			lFunc.Errorf("unsupported composite algorithm")
			return nil, errors.New("unsupported composite algorithm")
		}
		size, ok = compositeVariant(alg)
		if !ok {
			lFunc.Errorf("unsupported composite algorithm")
			return nil, errors.New("unsupported composite algorithm")
		}

		err = svc.checkKeySpecEngineCompliance(algorithm, size, engineInstance)
		if err != nil {
			lFunc.Errorf("key spec (type and size) is not compliant with the selected engine: %s", err)
			return nil, err
		}
		keyID, signer, err = engineInstance.ImportCompositeMLDSARSAPrivateKey(k)
	case *mlkem.DecapsulationKey768, *mlkem.DecapsulationKey1024:
		algorithm = "ML-KEM"
		if _, is768 := k.(*mlkem.DecapsulationKey768); is768 {
			size = 768
		} else {
			size = 1024
		}

		err = svc.checkKeySpecEngineCompliance(algorithm, size, engineInstance)
		if err != nil {
			lFunc.Errorf("key spec (type and size) is not compliant with the selected engine: %s", err)
			return nil, err
		}
		keyID, decapsulator, err = engineInstance.ImportMLKEMDecapsulationKey(k.(crypto.Decapsulator))
	default:
		lFunc.Errorf("unsupported private key type")
		return nil, errors.New("unsupported private key type")
	}
	if err != nil {
		lFunc.Errorf("failed to import private key: %s", err)
		return nil, errors.New("failed to import private key")
	}

	pubBytes, err := x509.MarshalPKIXPublicKey(keyPublicKey(signer, decapsulator))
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

func keyPublicKey(signer crypto.Signer, decapsulator crypto.Decapsulator) crypto.PublicKey {
	if decapsulator != nil {
		return decapsulator.Encapsulator()
	}

	return signer.Public()
}

func isKEMKey(key *models.Key) bool {
	return key.Algorithm == x509.MLKEM.String()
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

	if isKEMKey(key) {
		_, err = engineInstance.GetDecapsulationKeyByID(ctx, key.KeyID)
	} else {
		_, err = engineInstance.GetPrivateKeyByID(ctx, key.KeyID)
	}
	if err != nil {
		lFunc.Errorf("could not get key from engine: %s", err)
		return fmt.Errorf("key not found")
	}

	err = engineInstance.DeleteKey(ctx, key.KeyID)
	if err != nil {
		lFunc.Errorf("delete key error: %s", err)
		return err
	}

	lFunc.Debugf("deleting key %s (engine %s) from storage engine", key.KeyID, key.EngineID)
	err = svc.kmsStorage.Delete(ctx, key.KeyID, key.EngineID)
	if err != nil {
		lFunc.Errorf("delete by ID error: %s", err)
		return fmt.Errorf("failed to delete key from storage: %w", err)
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

	var digest []byte
	if strings.Contains(input.Algorithm, "PURE") {
		digest = input.Message
	} else {
		digest, err = calculateDigest(setup.Hash, input.MessageType, input.Message)
	}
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

	var digest []byte
	if strings.Contains(input.Algorithm, "PURE") {
		digest = input.Message
	} else {
		digest, err = calculateDigest(setup.Hash, input.MessageType, input.Message)
	}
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
		var valid bool
		switch pub := publicKey.(type) {
		case *ecdsa.PublicKey:
			valid = ecdsa.VerifyASN1(pub, digest, input.Signature)
		case ed25519.PublicKey:
			valid = ed25519.Verify(pub, digest, input.Signature)
		case *mldsa.PublicKey:
			valid = mldsa.Verify(pub, digest, input.Signature, nil) == nil
		case circlSign.PublicKey:
			scheme := pub.Scheme()
			valid = scheme.Verify(pub, digest, input.Signature, nil)
		case *x509.CompositePublicKey:
			valid = pub.Algorithm().CompositeVerify(pub, digest, nil, input.Signature)
		default:
			lFunc.Errorf("unsupported key type")
			return nil, errors.New("unsupported key type")
		}

		if !valid {
			return &models.MessageValidation{
				Valid: false,
			}, nil
		}
		return &models.MessageValidation{
			Valid: true,
		}, nil
	}
}

func (svc *KMSServiceBackend) getKEMKey(ctx context.Context, identifier string) (*models.Key, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	key, err := svc.GetKey(ctx, services.GetKeyInput{
		Identifier: identifier,
	})
	if err != nil {
		return nil, err
	}

	if !isKEMKey(key) {
		lFunc.Errorf("key %s is a %s key, not a KEM key", key.KeyID, key.Algorithm)
		return nil, errs.ErrValidateBadRequest
	}

	return key, nil
}

func (svc *KMSServiceBackend) EncapsulateKey(ctx context.Context, input services.EncapsulateKeyInput) (*models.KeyEncapsulation, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := kmsValidator.Struct(input)
	if err != nil {
		lFunc.Errorf("EncapsulateKeyInput struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	key, err := svc.getKEMKey(ctx, input.Identifier)
	if err != nil {
		return nil, err
	}

	pemBytes, err := base64.StdEncoding.DecodeString(key.PublicKey)
	if err != nil {
		lFunc.Errorf("could not decode public key: %s", err)
		return nil, errors.New("failed to decode public key")
	}

	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("failed to decode public key")
	}

	publicKey, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		lFunc.Errorf("could not parse public key: %s", err)
		return nil, errors.New("failed to parse public key")
	}

	encapsulator, ok := publicKey.(crypto.Encapsulator)
	if !ok {
		return nil, errors.New("key is not an encapsulation key")
	}

	sharedKey, ciphertext := encapsulator.Encapsulate()

	return &models.KeyEncapsulation{
		SharedKey:  sharedKey,
		Ciphertext: ciphertext,
	}, nil
}

func (svc *KMSServiceBackend) DecapsulateKey(ctx context.Context, input services.DecapsulateKeyInput) (*models.KeyDecapsulation, error) {
	lFunc := chelpers.ConfigureLogger(ctx, svc.logger)

	err := kmsValidator.Struct(input)
	if err != nil {
		lFunc.Errorf("DecapsulateKeyInput struct validation error: %s", err)
		return nil, errs.ErrValidateBadRequest
	}

	key, err := svc.getKEMKey(ctx, input.Identifier)
	if err != nil {
		return nil, err
	}

	engine, ok := svc.cryptoEngines[key.EngineID]
	if !ok {
		return nil, errors.New("engine not found")
	}

	decapsulator, err := (*engine).GetDecapsulationKeyByID(ctx, key.KeyID)
	if err != nil || decapsulator == nil {
		lFunc.Errorf("could not get decapsulation key: %v", err)
		return nil, errors.New("could not get decapsulation key")
	}

	sharedKey, err := decapsulator.Decapsulate(input.Ciphertext)
	if err != nil {
		lFunc.Errorf("decapsulate error: %s", err)
		return nil, err
	}

	return &models.KeyDecapsulation{SharedKey: sharedKey}, nil
}
