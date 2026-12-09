package pkcs11

import (
	"os"
	"sync"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/cryptoengines"
	pconfig "github.com/lamassuiot/lamassuiot/v4/engines/crypto/pkcs11/config"
	"github.com/lamassuiot/lamassuiot/v4/engines/crypto/pkcs11/docker"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

func TestPKCS11CryptoEngine(t *testing.T) {
	table := []struct {
		name     string
		function func(t *testing.T, engine cryptoengines.CryptoEngine)
	}{
		{"CreateECDSAPrivateKey", cryptoengines.SharedTestCreateECDSAPrivateKey},
		{"CreateRSAPrivateKey", cryptoengines.SharedTestCreateRSAPrivateKey},
		{"SignRSA_PSS", cryptoengines.SharedTestRSAPSSSignature},
		{"SignRSA_PKCS1v1_5", cryptoengines.SharedTestRSAPKCS1v15Signature},
		{"SignECDSA", cryptoengines.SharedTestECDSASignature},
		{"DeleteKey", cryptoengines.SharedTestDeleteKey},
		{"GetPrivateKeyByID", cryptoengines.SharedGetKey},
		{"GetPrivateKeyByIDNotFound", cryptoengines.SharedGetKeyNotFound},
		{"ListPrivateKeyIDs", cryptoengines.SharedListKeys},
		{"RenameKey", cryptoengines.SharedRenameKey},
		{"ImportRSAPrivateKey", cryptoengines.SharedTestImportRSAPrivateKey},
		{"ImportECDSAPrivateKey", cryptoengines.SharedTestImportECDSAPrivateKey},
	}

	beforeEach, err := setup(t)
	if err != nil {
		t.Fatal(err)
	}

	// The same engine, through the Backend contract it implements natively (N2).
	for _, bt := range append(cryptoengines.SharedBackendTests(), cryptoengines.SharedNativeBackendTests()...) {
		table = append(table, struct {
			name     string
			function func(t *testing.T, engine cryptoengines.CryptoEngine)
		}{"Backend/" + bt.Name, func(t *testing.T, engine cryptoengines.CryptoEngine) {
			backend, ok := engine.(cryptoengines.Backend)
			require.True(t, ok, "the PKCS#11 engine implements Backend natively")
			bt.Fn(t, backend)
		}})
	}

	for _, tt := range table {
		t.Run(tt.name, func(t *testing.T) {
			engine, err := beforeEach()
			if err != nil {
				t.Fatal(err)
			}

			// Run test
			tt.function(t, engine)
		})
	}
}

var (
	setupOnce   sync.Once
	setupEngine func() (cryptoengines.CryptoEngine, error)
	setupErr    error
)

// setup starts one NetHSM for the package: every test function shares it, since provisioning a running NetHSM again
// fails. Each call of the returned function resets the HSM and builds a new engine.
func setup(t *testing.T) (func() (cryptoengines.CryptoEngine, error), error) {
	if _, ok := os.LookupEnv("PKCS11_MODULE_PATH"); !ok {
		t.Skip("PKCS11_MODULE_PATH not set")
	}
	setupOnce.Do(func() { setupEngine, setupErr = preparePKCS11CryptoEngine(t) })
	return setupEngine, setupErr
}

func preparePKCS11CryptoEngine(t *testing.T) (func() (cryptoengines.CryptoEngine, error), error) {
	soPath, ok := os.LookupEnv("PKCS11_MODULE_PATH")
	if !ok {
		t.Skip("PKCS11_MODULE_PATH not set")
	}
	if label := os.Getenv("PKCS11_TOKEN_LABEL"); label != "" {
		return prepareLocalToken(soPath, label, os.Getenv("PKCS11_TOKEN_PIN"))
	}

	beforeEach, _, engineConf, err := docker.RunNetHsmV2Docker(false, soPath)
	if err != nil {
		return nil, err
	}

	logger := logrus.New().WithField("test", "PKCS11")

	ceConfig := config.CryptoEngineConfigAdapter[pconfig.PKCS11Config]{
		ID:       "dockertest-pkcs11",
		Metadata: make(map[string]any),
		Type:     config.PKCS11Provider,
		Config:   engineConf,
	}

	return func() (cryptoengines.CryptoEngine, error) {
		beforeEach()
		engine, err := NewPKCS11Engine(logger, ceConfig)
		if err != nil {
			return nil, err
		}

		return engine, nil
	}, nil
}

// prepareLocalToken runs the suites against an initialised token of a local module (for instance SoftHSMv2, whose
// CKA_ID and CKA_LABEL are independent, unlike NetHSM's): PKCS11_MODULE_PATH, PKCS11_TOKEN_LABEL and PKCS11_TOKEN_PIN.
// Every object of the token is destroyed before each test.
func prepareLocalToken(soPath, label, pin string) (func() (cryptoengines.CryptoEngine, error), error) {
	ceConfig := config.CryptoEngineConfigAdapter[pconfig.PKCS11Config]{
		ID:       "local-pkcs11",
		Metadata: make(map[string]any),
		Type:     config.PKCS11Provider,
		Config:   pconfig.PKCS11Config{ModulePath: soPath, TokenLabel: label, TokenPin: config.Password(pin)},
	}
	logger := logrus.New().WithField("test", "PKCS11")
	return func() (cryptoengines.CryptoEngine, error) {
		engine, err := NewPKCS11Engine(logger, ceConfig)
		if err != nil {
			return nil, err
		}
		e := engine.(*pkcs11EngineContext)
		session, err := e.openLoggedInSession()
		if err != nil {
			return nil, err
		}
		defer e.lowApi.CloseSession(session)
		handles, err := findAllObjects(*e.lowApi, session, nil)
		if err != nil {
			return nil, err
		}
		for _, h := range handles {
			if err := e.lowApi.DestroyObject(session, h); err != nil {
				return nil, err
			}
		}
		return engine, nil
	}, nil
}
