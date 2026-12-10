// SPDX-License-Identifier: AGPL-3.0-only

package catokms

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The tool upgrades a Lamassu 3.8 database only (3.8.0 and 3.8.1 leave the same schema versions): it runs while the ca
// schema is at its 3.8 version, does nothing once the ca schema is migrated, and refuses any other database.
func TestCheckDatabaseVersion(t *testing.T) {
	const (
		kms38   = int64(20251031174938)
		ca38    = int64(20260520120000)
		ca37    = int64(20251217120000)
		kmsV4   = int64(20261124100000)
		caV4    = int64(20261104130000)
		kmsOld  = int64(1)
		missing = noSchemaVersion
	)
	for name, tc := range map[string]struct {
		kms, ca int64
		run     bool
		refused bool
	}{
		"a 3.8 database is migrated":                                         {kms: kms38, ca: ca38, run: true},
		"a 3.8 database whose kms schema an interrupted upgrade migrated":    {kms: kmsV4, ca: ca38, run: true},
		"a database whose ca schema is migrated has nothing left":            {kms: kmsV4, ca: caV4},
		"a ca migration that stopped before the key references is completed": {kms: kmsV4, ca: 20261027120000, run: true},
		"the key references migration leaves nothing to register":            {kms: kmsV4, ca: 20261030120000},
		"a 3.7 database is refused":                                          {kms: kms38, ca: ca37, refused: true},
		"a ca schema without migrations is refused":                          {kms: kms38, ca: missing, refused: true},
		"a kms schema older than 3.8 is refused":                             {kms: kmsOld, ca: ca38, refused: true},
		"a kms schema without migrations is refused":                         {kms: missing, ca: ca38, refused: true},
		"an empty database is refused":                                       {kms: missing, ca: missing, refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			run, err := checkDatabaseVersion(tc.kms, tc.ca)
			if tc.refused {
				require.Error(t, err)
				require.Contains(t, err.Error(), "3.8")
				require.False(t, run)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.run, run)
		})
	}
}
