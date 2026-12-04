package resources

var CertificateFilterableFields = map[string]FilterFieldType{
	"type":                          EnumFilterFieldType,
	"serial_number":                 StringFilterFieldType,
	"subject.common_name":           StringFilterFieldType,
	"subject_key_id":                StringFilterFieldType,
	"issuer_meta.id":                StringFilterFieldType,
	"status":                        EnumFilterFieldType,
	"engine_id":                     StringFilterFieldType,
	"valid_to":                      DateFilterFieldType,
	"valid_from":                    DateFilterFieldType,
	"revocation_timestamp":          DateFilterFieldType,
	"revocation_reason":             EnumFilterFieldType,
	"metadata":                      JsonFilterFieldType,
	"extensions.key_usage":          StringArrayFilterFieldType,
	"extensions.extended_key_usage": StringArrayFilterFieldType,
	"is_ca":                         EnumFilterFieldType,
	"has_private_key":               EnumFilterFieldType,
}

var CAFilterableFields = map[string]FilterFieldType{
	"id":                            StringFilterFieldType,
	"profile_id":                    StringFilterFieldType,
	"type":                          EnumFilterFieldType,
	"serial_number":                 StringFilterFieldType,
	"subject.common_name":           StringFilterFieldType,
	"subject_key_id":                StringFilterFieldType,
	"issuer_meta.id":                StringFilterFieldType,
	"status":                        EnumFilterFieldType,
	"engine_id":                     StringFilterFieldType,
	"valid_to":                      DateFilterFieldType,
	"valid_from":                    DateFilterFieldType,
	"revocation_timestamp":          DateFilterFieldType,
	"revocation_reason":             EnumFilterFieldType,
	"metadata":                      JsonFilterFieldType,
	"extensions.key_usage":          StringArrayFilterFieldType,
	"extensions.extended_key_usage": StringArrayFilterFieldType,
	"is_ca":                         EnumFilterFieldType,
	"has_private_key":               EnumFilterFieldType,
}

var KMSFilterableFields = map[string]FilterFieldType{
	"id":                       StringFilterFieldType,
	"public_key_id":            StringFilterFieldType,
	"digest":                   StringFilterFieldType,
	"engine_id":                StringFilterFieldType,
	"has_private_key":          EnumFilterFieldType,
	"object_type":              StringFilterFieldType,
	"state":                    StringFilterFieldType,
	"cryptographic_usage_mask": NumberFilterFieldType,
	"algorithm":                StringFilterFieldType,
	"size":                     NumberFilterFieldType,
	"public_key":               StringFilterFieldType,
	"creation_ts":              DateFilterFieldType,
	"name":                     StringFilterFieldType,
	"tags":                     StringArrayFilterFieldType,
	"metadata":                 JsonFilterFieldType,
}

var IssuanceProfileFilterableFields = map[string]FilterFieldType{
	"id":   StringFilterFieldType,
	"name": StringFilterFieldType,
}

var CRLSettingsFilterableFields = map[string]FilterFieldType{
	"ca_id":      StringFilterFieldType,
	"status":     StringFilterFieldType,
	"legacy_ski": StringFilterFieldType,
}

var DMSFilterableFields = map[string]FilterFieldType{
	"id":            StringFilterFieldType,
	"name":          StringFilterFieldType,
	"creation_date": DateFilterFieldType,
	"metadata":      JsonFilterFieldType,
	"settings":      JsonFilterFieldType,
}

var DeviceFilterableFields = map[string]FilterFieldType{
	"id":                 StringFilterFieldType,
	"dms_owner":          StringFilterFieldType,
	"creation_timestamp": DateFilterFieldType,
	"status":             EnumFilterFieldType,
	"tags":               StringArrayFilterFieldType,
	"metadata":           JsonFilterFieldType,
	"identity_slot":      JsonFilterFieldType,
}

var DeviceEventFilterableFields = map[string]FilterFieldType{
	"event_ts":          DateFilterFieldType,
	"event_type":        EnumFilterFieldType,
	"description":       StringFilterFieldType,
	"source":            StringFilterFieldType,
	"structured_fields": JsonFilterFieldType,
}

var AlertFilterableFields = map[string]FilterFieldType{
	"event_type": StringFilterFieldType,
	"seen_at":    DateFilterFieldType,
	"counter":    NumberFilterFieldType,
}
