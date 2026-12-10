// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
)

type PKCS11Config struct {
	TokenLabel         string                   `mapstructure:"token"`
	TokenPin           config.Password          `mapstructure:"pin"`
	ModulePath         string                   `mapstructure:"module_path"`
	ModuleExtraOptions PKCS11ModuleExtraOptions `mapstructure:"module_extra_options"`
}

type PKCS11ModuleExtraOptions struct {
	Env map[string]string `mapstructure:"env"`
}
