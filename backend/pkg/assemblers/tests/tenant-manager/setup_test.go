package tenantmanager

import (
	"log"
	"os"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/assemblers/tests"
)

var serverTest *tests.TestServer

func TestMain(m *testing.M) {
	var err error
	serverTest, err = tests.TestServiceBuilder{}.
		WithDatabase("ca", "kms", "controlplane").
		WithService(tests.TENANT_MANAGER).
		BuildSuite()
	if err != nil {
		log.Fatalf("could not create Tenant Manager test server: %s", err)
	}

	code := m.Run()
	serverTest.AfterSuite()
	os.Exit(code)
}
