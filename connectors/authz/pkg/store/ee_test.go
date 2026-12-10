//go:build enterprise

package store

// Registers the Oracle Authz database provider and its test database,
// selected with LAMASSU_TEST_STORAGE_PROVIDER=oracle.
import (
	_ "github.com/lamassuiot/lamassuiot/v4/ee/connectors/authz/oracle"
	"github.com/lamassuiot/lamassuiot/v4/ee/connectors/authz/oracle/gormplugin"
	_ "github.com/lamassuiot/lamassuiot/v4/ee/connectors/authz/oracle/oracletest"
	"gorm.io/gorm"
)

func init() {
	testAuthzPlugins["oracle"] = func() gorm.Plugin { return gormplugin.NewOracleAuthzGormPlugin() }
}
