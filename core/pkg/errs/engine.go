// SPDX-License-Identifier: AGPL-3.0-only

package errs

import "errors"

var (
	ErrEngineAlgNotSupported      error = errors.New("signing algorithm not supported")
	ErrEngineHashAlgInconsistency error = errors.New("inconsistency between hashed message and signature algorithm")
)
