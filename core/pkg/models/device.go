// SPDX-License-Identifier: AGPL-3.0-only

package models

import (
	"time"
)

type DeviceStatus string

const (
	DeviceNoIdentity     DeviceStatus = "NO_IDENTITY"
	DeviceActive         DeviceStatus = "ACTIVE"
	DeviceRenewalWindow  DeviceStatus = "RENEWAL_PENDING" //A slot should be ReEnrolled
	DeviceAboutToExpire  DeviceStatus = "EXPIRING_SOON"   //A slot has a Critical certificate and should be ReEnrolled
	DeviceExpired        DeviceStatus = "EXPIRED"
	DeviceRevoked        DeviceStatus = "REVOKED"
	DeviceDecommissioned DeviceStatus = "DECOMMISSIONED"
)

type SlotStatus string

const (
	SlotActive        SlotStatus = "ACTIVE"
	SlotRenewalWindow SlotStatus = "RENEWAL_PENDING" //PreventiveEnroll
	SlotAboutToExpire SlotStatus = "EXPIRING_SOON"
	SlotExpired       SlotStatus = "EXPIRED"
	SlotRevoke        SlotStatus = "REVOKED"
)

type Device struct {
	ID                string                    `json:"id" gorm:"primaryKey"`
	Tags              []string                  `json:"tags" gorm:"serializer:json"`
	Status            DeviceStatus              `json:"status"`
	Icon              string                    `json:"icon"`
	IconColor         string                    `json:"icon_color"`
	CreationTimestamp time.Time                 `json:"creation_timestamp"`
	Metadata          map[string]any            `json:"metadata" gorm:"serializer:json"`
	DMSOwner          string                    `json:"dms_owner"`
	IdentitySlot      *Slot[string]             `json:"identity,omitempty" gorm:"serializer:json"`
	ExtraSlots        map[string]*Slot[any]     `json:"slots" gorm:"serializer:json"`
	Events            map[time.Time]DeviceEvent `json:"-" gorm:"-"`
}

type Slot[E any] struct {
	Status         SlotStatus                `json:"status"`
	ActiveVersion  int                       `json:"active_version"`
	SecretType     CryptoSecretType          `json:"type"`
	Secrets        map[int]E                 `json:"versions"` // version -> secret
	ExpirationDate *time.Time                `json:"expiration_date,omitempty"`
	Events         map[time.Time]DeviceEvent `json:"events" gorm:"serializer:json"`
}

type DeviceEventType string

const (
	DeviceEventTypeCreated              DeviceEventType = "CREATED"
	DeviceEventTypeProvisioned          DeviceEventType = "PROVISIONED"
	DeviceEventTypeReProvisioned        DeviceEventType = "RE-PROVISIONED"
	DeviceEventTypeRenewed              DeviceEventType = "RENEWED"
	DeviceEventTypeShadowUpdated        DeviceEventType = "SHADOW-UPDATED"
	DeviceEventTypeStatusUpdated        DeviceEventType = "STATUS-UPDATED"
	DeviceEventTypeStatusDecommissioned DeviceEventType = "DECOMMISSIONED"
	// DeviceEventTypeUnknown is emitted by the legacy-events migration when an
	// event's `type` was missing in the old JSON column. Keep it in the enum so
	// API responses for migrated rows don't violate the OpenAPI contract.
	DeviceEventTypeUnknown DeviceEventType = "UNKNOWN"
)

type DeviceEvent struct {
	ID                string          `json:"id,omitempty" gorm:"-"`
	EventTS           time.Time       `json:"event_ts" gorm:"-"`
	EventType         DeviceEventType `json:"type"`
	EventDescriptions string          `json:"description"`
	Source            string          `json:"source,omitempty" gorm:"-"`
	StructuredFields  map[string]any  `json:"structured_fields" gorm:"serializer:json"`
}

type DeviceEventRecord struct {
	ID               string         `json:"id" gorm:"primaryKey"`
	DeviceID         string         `json:"device_id"`
	EventTS          time.Time      `json:"event_ts"`
	EventType        string         `json:"event_type"`
	Description      string         `json:"description,omitempty"`
	Source           string         `json:"source,omitempty"`
	StructuredFields map[string]any `json:"structured_fields" gorm:"serializer:json"`
}

func (DeviceEventRecord) TableName() string {
	return "device_events"
}

type DevicesStats struct {
	TotalDevices  int                  `json:"total"`
	DevicesStatus map[DeviceStatus]int `json:"status_distribution"`
}

// DeviceGroupFilterOption represents a filter criterion for dynamic device group membership.
// This is a copy of resources.FilterOption to avoid circular dependencies.
type DeviceGroupFilterOption struct {
	Field           string `json:"field"`
	FilterOperation int    `json:"operand"`
	Value           string `json:"value"`
}

type DeviceGroup struct {
	ID          string                    `json:"id" gorm:"primaryKey"`
	Name        string                    `json:"name" gorm:"uniqueIndex"`
	Description string                    `json:"description"`
	ParentID    *string                   `json:"parent_id,omitempty" gorm:"column:parent_id"`
	Criteria    []DeviceGroupFilterOption `json:"criteria" gorm:"serializer:json"`
	CreatedAt   time.Time                 `json:"created_at"`
	UpdatedAt   time.Time                 `json:"updated_at"`

	// Transient field for API response generation - not stored in DB
	OwnCriteriaCount int `json:"-" gorm:"-"`
}
