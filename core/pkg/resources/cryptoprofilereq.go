package resources

import "github.com/lamassuiot/lamassuiot/v4/core/pkg/models"

// CryptoProfileBody creates or replaces a crypto profile.
type CryptoProfileBody struct {
	Name              string                 `json:"name"`
	Description       string                 `json:"description"`
	AllowedAlgorithms []models.AlgorithmRule `json:"allowed_algorithms"`
}

var CryptoProfileFilterableFields = map[string]FilterFieldType{
	"id":          StringFilterFieldType,
	"name":        StringFilterFieldType,
	"description": StringFilterFieldType,
	"created_at":  DateFilterFieldType,
	"updated_at":  DateFilterFieldType,
}
