package config

import (
	authzcore "github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/core"
	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
)

type CAClient struct {
	cconfig.HTTPClient `mapstructure:",squash"`
}

type KMSClient struct {
	cconfig.HTTPClient `mapstructure:",squash"`
}

type AuthzClient struct {
	cconfig.HTTPClient `mapstructure:",squash"`
	// Engine, when set, replaces the remote authz client built from the
	// connection settings. Code only: it cannot be set from configuration.
	Engine authzcore.AuthzEngine `mapstructure:"-" json:"-" yaml:"-"`
}
