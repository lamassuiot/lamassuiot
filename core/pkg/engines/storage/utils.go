// SPDX-License-Identifier: AGPL-3.0-only

package storage

import (
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
)

type StorageListRequest[E any] struct {
	ExhaustiveRun bool
	ApplyFunc     func(E)
	QueryParams   *resources.QueryParameters
	ExtraOpts     map[string]any
}
