package models

// Subjects name the resource an event or an audit record is about. The event
// and audit publishers build them with these functions so that both name a
// resource the same way.

func CASubject(caID string) string                  { return "ca/" + caID }
func CertificateSubject(serialNumber string) string { return "certificate/" + serialNumber }
func IssuanceProfileSubject(profileID string) string {
	return "profile/" + profileID
}
func KMSKeySubject(keyID string) string         { return "kms/" + keyID }
func DeviceSubject(deviceID string) string      { return "device/" + deviceID }
func DeviceEventSubject(deviceID string) string { return "device/" + deviceID + "/event" }
func DeviceGroupSubject(groupID string) string  { return "device-group/" + groupID }
func DMSSubject(dmsID string) string            { return "dms/" + dmsID }
func CRLSubject(caID string) string             { return "crl/" + caID }
