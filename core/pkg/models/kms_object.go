package models

import (
	"time"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/kmip"
)

// ManagedObject is one KMIP managed object as kms.managed_objects stores it, with its links and the Alternative Name and
// Object Group attributes (C2). It is what the lifecycle operations of the KMS work on (C3): a REST key is a row of
// kms_keys_view (Key), a KMIP Unique Identifier names one ManagedObject. Not an API type.
type ManagedObject struct {
	ID, ObjectType, EngineID, EngineKeyID, State, Algorithm, Name, Digest string
	Length, UsageMask                                                     int
	Sensitive, AlwaysSensitive, Extractable, NeverExtractable             bool

	InitialDate, ActivationDate, DeactivationDate, DestroyDate                     *time.Time
	CompromiseOccurrenceDate, CompromiseDate, LastChangeDate, OriginalCreationDate *time.Time

	RevocationReason *kmip.RevocationReason
	UsageLimits      *kmip.UsageLimits
	// CryptographicParameters is the key's default for Encrypt and Decrypt (C4), nil when none was set.
	CryptographicParameters *kmip.CryptographicParameters

	Links            []kmip.Link
	AlternativeNames []string
	ObjectGroups     []string
}
