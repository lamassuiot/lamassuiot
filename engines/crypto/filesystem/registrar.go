// SPDX-License-Identifier: AGPL-3.0-only

package filesystem

import (
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/engines/cryptoengines"
	log "github.com/sirupsen/logrus"
)

func Register() {
	cryptoengines.RegisterCryptoEngine(config.FilesystemProvider, func(logger *log.Entry, conf config.CryptoEngineConfig) (cryptoengines.CryptoEngine, error) {
		ceConfig, _ := config.CryptoEngineConfigAdapter[FilesystemEngineConfig]{}.Marshal(conf)
		return NewFilesystemPEMEngine(logger, *ceConfig)
	})
}
