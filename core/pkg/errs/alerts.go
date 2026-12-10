// SPDX-License-Identifier: AGPL-3.0-only

package errs

import "errors"

var (
	ErrSubscriptionNotFound error = errors.New("subscription not found")
)
