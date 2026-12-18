// SPDX-License-Identifier: LicenseRef-Lamassu-Enterprise

// Package register enables the Lamassu Enterprise features. The binaries
// import it from files built only with -tags enterprise, so it is the single
// place to wire in a new enterprise feature.
package register

import (
	// Registers the Oracle Authz database provider.
	_ "github.com/lamassuiot/lamassuiot/v4/ee/connectors/authz/oracle"
	"github.com/lamassuiot/lamassuiot/v4/ee/connectors/authz/oracle/gormplugin"
	"github.com/lamassuiot/lamassuiot/v4/ee/engines/storage/oracle"
	oraclesubsystem "github.com/lamassuiot/lamassuiot/v4/ee/engines/storage/oracle/subsystem"
)

func init() {
	oracle.RegisterGORMPlugin(gormplugin.NewOracleAuthzGormPlugin())
	oracle.Register()
	oraclesubsystem.Register()
}
