package models

const HttpSourceHeader = "x-lms-source"
const HttpRequestIDHeader = "x-request-id"

const KMSSource = "service/kms"
const CASource = "service/ca"
const DMSManagerSource = "service/ra"
const DeviceManagerSource = "service/devmanager"
const VASource = "service/va"
const AlertsSource = "service/alerts"

type UpdateModel[E any] struct {
	Previous E `json:"previous"`
	Updated  E `json:"updated"`
}

type EventType string

const (
	EventCreateCAKey            EventType = "ca.create"
	EventRequestCAKey           EventType = "ca.request"
	EventImportCAKey            EventType = "ca.import"
	EventImportCACertificateKey EventType = "ca.certificate.import"
	EventUpdateCAProfileKey     EventType = "ca.profile.update"
	EventUpdateCAStatusKey      EventType = "ca.status.update"
	EventUpdateCAMetadataKey    EventType = "ca.metadata.update"
	EventReissueCAKey           EventType = "ca.reissue"
	EventSignCertificateKey     EventType = "ca.sign.certificate"
	EventDeleteCAKey            EventType = "ca.delete"

	EventCreateKMSKey          EventType = "kms.create"
	EventImportKMSKey          EventType = "kms.import"
	EventUpdateKMSKeyMetadata  EventType = "kms.metadata.update"
	EventUpdateKMSKeyAliases   EventType = "kms.aliases.update"
	EventUpdateKMSKeyName      EventType = "kms.name.update"
	EventUpdateKMSKeyTags      EventType = "kms.tags.update"
	EventActivateKMSKey        EventType = "kms.activate"
	EventRevokeKMSKey          EventType = "kms.revoke"
	EventDestroyKMSKey         EventType = "kms.destroy"
	EventCheckKMSKey           EventType = "kms.check"
	EventSignMessageKMSKey     EventType = "kms.sign"
	EventVerifySignatureKMSKey EventType = "kms.verify"
	// Encrypt and Decrypt are audited only: no event-bus event (C4 D17).
	EventEncryptKMSKey EventType = "kms.encrypt"
	EventDecryptKMSKey EventType = "kms.decrypt"

	EventCreateCryptoProfile EventType = "crypto_profile.create"
	EventUpdateCryptoProfile EventType = "crypto_profile.update"
	EventDeleteCryptoProfile EventType = "crypto_profile.delete"

	EventCreateIssuanceProfileKey EventType = "profile.issuance.create"
	EventUpdateIssuanceProfileKey EventType = "profile.issuance.update"
	EventDeleteIssuanceProfileKey EventType = "profile.issuance.delete"

	EventCreateCertificateKey         EventType = "certificate.create"
	EventImportCertificateKey         EventType = "certificate.import"
	EventUpdateCertificateStatusKey   EventType = "certificate.status.update"
	EventUpdateCertificateMetadataKey EventType = "certificate.metadata.update"
	EventDeleteCertificateKey         EventType = "certificate.delete"

	EventCreateDMSKey          EventType = "dms.create"
	EventUpdateDMSKey          EventType = "dms.update"
	EventUpdateDMSMetadataKey  EventType = "dms.metadata.update"
	EventDeleteDMSKey          EventType = "dms.delete"
	EventEnrollKey             EventType = "dms.enroll"
	EventReEnrollKey           EventType = "dms.reenroll"
	EventBindDeviceIdentityKey EventType = "dms.bind-device-id"

	EventCreateDeviceKey         EventType = "device.create"
	EventUpdateDeviceIDSlotKey   EventType = "device.identity.update"
	EventUpdateDeviceStatusKey   EventType = "device.status.update"
	EventUpdateDeviceMetadataKey EventType = "device.metadata.update"
	EventDeleteDeviceKey         EventType = "device.delete"
	EventCreateDeviceEventKey    EventType = "device.event.create"

	EventCreateDeviceGroupKey EventType = "device-group.create"
	EventUpdateDeviceGroupKey EventType = "device-group.update"
	EventDeleteDeviceGroupKey EventType = "device-group.delete"

	EventUpdateCRLSettings EventType = "va.crl-settings.update"
	EventInitCRLSettings   EventType = "va.crl-settings.init"
	// EventFinalizeCRLSettings: the CA was revoked or expired; its final CRL, if any, is published.
	EventFinalizeCRLSettings EventType = "va.crl-settings.finalize"
	// EventArchiveCRLSettings: the CA was deleted; its last CRL is still served.
	EventArchiveCRLSettings EventType = "va.crl-settings.archive"
	EventDeleteCRLSettings  EventType = "va.crl-settings.delete"
	// EventCreateCRL keeps its published name: it is part of the event contract consumers already use.
	EventCreateCRL EventType = "va.role.crl.create"

	EventAnyKey EventType = "any"
)
