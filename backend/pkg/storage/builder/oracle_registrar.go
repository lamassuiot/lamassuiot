package builder

import (
	"github.com/lamassuiot/lamassuiot/v4/ee/connectors/authz/oracle/gormplugin"
	"github.com/lamassuiot/lamassuiot/v4/ee/engines/storage/oracle"
	oraclesubsystem "github.com/lamassuiot/lamassuiot/v4/ee/engines/storage/oracle/subsystem"
)

func init() {
	oracle.RegisterGORMPlugin(gormplugin.NewOracleAuthzGormPlugin())
	oracle.Register()
	oraclesubsystem.Register()
}
