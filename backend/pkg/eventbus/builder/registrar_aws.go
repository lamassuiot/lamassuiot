// SPDX-License-Identifier: AGPL-3.0-only

//go:build !noaws

package builder

import "github.com/lamassuiot/lamassuiot/v4/engines/eventbus/aws"

func init() {
	aws.Register()
}
