// SPDX-License-Identifier: AGPL-3.0-only

package models

type CryptoSecretType string

const (
	TokenSlotProfile      CryptoSecretType = "TOKEN"
	X509SlotProfileType   CryptoSecretType = "x509"
	SshKeySlotProfileType CryptoSecretType = "SSH_KEY"
	OtherSlotProfileType  CryptoSecretType = "OTHER"
)
