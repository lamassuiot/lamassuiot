package models

import (
	"time"
)

type CertificateType string

const (
	CertificateTypeManaged            CertificateType = "MANAGED"
	CertificateTypeImportedWithKey    CertificateType = "IMPORTED_WITH_KEY"
	CertificateTypeImportedWithoutKey CertificateType = "IMPORTED_WITHOUT_KEY"
)

type ValidityType string

var (
	Duration ValidityType = "Duration"
	Time     ValidityType = "Time"
)

type CertificateStatus string

const (
	StatusActive   CertificateStatus = "ACTIVE"
	StatusExpired  CertificateStatus = "EXPIRED"
	StatusRevoked  CertificateStatus = "REVOKED"
	StatusInactive CertificateStatus = "INACTIVE"
)

type Certificate struct {
	SerialNumber        string                `json:"serial_number" gorm:"primaryKey"`
	TenantID            string                `json:"tenant_id" gorm:"index;not null"`
	SubjectKeyID        string                `json:"subject_key_id"`
	AuthorityKeyID      string                `json:"authority_key_id"`
	Metadata            map[string]any        `json:"metadata" gorm:"serializer:json"`
	Status              CertificateStatus     `json:"status"`
	Certificate         *X509Certificate      `json:"certificate"`
	KeyMetadata         KeyStrengthMetadata   `json:"key_metadata" gorm:"embedded;embeddedPrefix:key_meta_"`
	Subject             Subject               `json:"subject" gorm:"embedded;embeddedPrefix:subject_"`
	Issuer              Subject               `json:"issuer" gorm:"embedded;embeddedPrefix:issuer_"`
	ValidFrom           time.Time             `json:"valid_from"`
	Extensions          CertificateExtensions `json:"extensions" gorm:"embedded;embeddedPrefix:extensions_"`
	IssuerCAMetadata    IssuerCAMetadata      `json:"issuer_metadata" gorm:"embedded;embeddedPrefix:issuer_meta_"`
	ValidTo             time.Time             `json:"valid_to"`
	RevocationTimestamp time.Time             `json:"revocation_timestamp"`
	RevocationReason    RevocationReason      `json:"revocation_reason" gorm:"serializer:text"`
	Type                CertificateType       `json:"type"`
	EngineID            string                `json:"engine_id"`
	// KeyID is the ID of the certificate's key in the KMS, empty when the KMS does not hold it (stored as
	// NULL, which the foreign key does not check). With EngineID it identifies the key, and the database
	// keeps the KMS from deleting it while the certificate references it.
	KeyID string `json:"key_id" gorm:"serializer:nullstring"`
	// HasPrivateKey is derived at read time from the KMS through certificates_view; it is not a stored column.
	HasPrivateKey bool `json:"has_private_key" gorm:"->"`
	IsCA          bool `json:"is_ca"`
}

type CertificateExtensions struct {
	KeyUsage         X509KeyUsage      `json:"key_usage" gorm:"type:jsonb;serializer:json"`
	ExtendedKeyUsage []X509ExtKeyUsage `json:"extended_key_usage" gorm:"type:jsonb;serializer:json"`
}

type MetadataResourceLink struct {
	ResourceType string `json:"resource_type"`
	ResourceID   string `json:"resource_id"`
}

type Validity struct {
	Type     ValidityType `json:"type"`
	Duration TimeDuration `json:"duration,omitempty" gorm:"serializer:text"`
	Time     time.Time    `json:"time"`
}

type IssuerCAMetadata struct {
	SN    string `json:"serial_number" gorm:"column:serial_number"`
	ID    string `json:"id"`
	Level int    `json:"level"`
}

type CACertificate struct {
	ID                      string         `json:"id"`
	TenantID                string         `json:"tenant_id" gorm:"index;not null"`
	Certificate             Certificate    `json:"certificate" gorm:"foreignKey:CertificateSerialNumber;references:SerialNumber"`
	CertificateSerialNumber string         `json:"serial_number" gorm:"column:serial_number"`
	Metadata                map[string]any `json:"metadata" gorm:"serializer:json"`
	CreationTS              time.Time      `json:"creation_ts"`
	Level                   int            `json:"level"`
	ProfileID               string         `json:"profile_id"`
}

// CAStats are the CA statistics. Certificate statistics are served separately
// (CertificatesStats, GET /v1/certificates/stats) so each is computed under the read
// filter of its own entity.
type CAStats struct {
	CACertificatesStats CACertificatesStats `json:"cas"`
}
type CACertificatesStats struct {
	TotalCAs                 int                       `json:"total"`
	CAsDistributionPerEngine map[string]int            `json:"engine_distribution"`
	CAsStatus                map[CertificateStatus]int `json:"status_distribution"`
}
type CertificatesStats struct {
	TotalCertificates            int                       `json:"total"`
	CertificateDistributionPerCA map[string]int            `json:"ca_distribution"`
	CertificateStatus            map[CertificateStatus]int `json:"status_distribution"`
}

type MonitoringExpirationDelta struct {
	Delta     TimeDuration `json:"delta"`
	Name      string       `json:"name"`
	Triggered bool         `json:"triggered"`
}

const (
	CAMetadataMonitoringExpirationDeltasKey = "lamassu.io/ca/expiration-deltas"
)

type CAMetadataMonitoringExpirationDeltas []MonitoringExpirationDelta

const (
	DMSAttachedToDeviceKey = "lamassu.io/ra/attached-to"
)

const (
	CAMetadataReissuedAsKey    = "lamassu.io/ca/reissued-as"
	CAMetadataReissuedAtKey    = "lamassu.io/ca/reissued-at"
	CAMetadataReissuedFromKey  = "lamassu.io/ca/reissued-from"
	CAMetadataReissueReasonKey = "lamassu.io/ca/reissue-reason"
)

// CAMetadataSuspendedByCascadeKey marks a certificate, or the certificate of a sub-CA, that the hold of a CA put on
// hold. Its value is the ID of that CA: releasing the CA releases the certificates it marks. Any later status change of
// the certificate removes the mark.
const CAMetadataSuspendedByCascadeKey = "lamassu.io/ca/suspended-by-cascade"

type CAAttachedToDevice struct {
	AuthorizedBy struct {
		RAID string `json:"ra_id"`
	} `json:"authorized_by"`
	DeviceID string `json:"device_id"`
}
