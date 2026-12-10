// SPDX-License-Identifier: AGPL-3.0-only

package models

type SignMessageType string

const (
	Raw    SignMessageType = "raw"
	Hashed SignMessageType = "hash"
)
