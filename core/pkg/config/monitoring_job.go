// SPDX-License-Identifier: AGPL-3.0-only

package config

type MonitoringJob struct {
	Enabled   bool   `mapstructure:"enabled"`
	Frequency string `mapstructure:"frequency"`
}
