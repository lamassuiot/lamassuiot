package authz

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/engine"
	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/models"
	"github.com/stretchr/testify/require"
)

// The policy builder offers every relation the schema declares, so each one must yield a policy the
// server accepts. A relation that the validator always rejects (such as a self-reference, which
// validateSimpleRelationPaths treats as a repeated vertex) is an option no one can save.
func TestPKISchemaRelationsYieldValidPolicies(t *testing.T) {
	registry, err := PKISchemas()
	require.NoError(t, err)

	for _, schema := range registry.GetAll() {
		for _, rel := range schema.Relations {
			var target *engine.SchemaDefinition
			for _, candidate := range registry.GetAll() {
				if candidate.EntityType == rel.TargetEntity {
					target = candidate
				}
			}
			require.NotNil(t, target, "%s.%s: unknown target entity %q", schema.SchemaName, schema.EntityType, rel.TargetEntity)

			policy := &models.Policy{
				ID:   "relation-check",
				Name: "relation check",
				Rules: []*models.Rule{{
					Namespace:  "pki",
					SchemaName: schema.SchemaName,
					EntityType: schema.EntityType,
					Actions:    []string{"read"},
					Relations: []models.RelationRule{{
						ToSchemaName: target.SchemaName,
						ToEntityType: target.EntityType,
						Via:          rel.ForeignKey,
						Actions:      []string{"read"},
					}},
				}},
			}
			require.NoError(t, engine.ValidatePolicyStruct(policy), "%s.%s relation %q", schema.SchemaName, schema.EntityType, rel.Name)
		}
	}
}

func TestPKISchemasLoadsEmbeddedSchema(t *testing.T) {
	registry, err := PKISchemas()
	if err != nil {
		t.Fatalf("load embedded PKI schemas: %v", err)
	}

	if _, err := registry.GetBySchemaEntity("ca", "certificate"); err != nil {
		t.Fatalf("get certificate schema: %v", err)
	}
}

func TestCRLSettingsColumnContract(t *testing.T) {
	registry, err := PKISchemas()
	require.NoError(t, err)
	settings, err := registry.GetBySchemaEntity("va", "crl_settings")
	require.NoError(t, err)
	require.Equal(t, []string{"ca_id"}, settings.PrimaryKeys)
	require.Contains(t, settings.AtomicActions, "delete", "archived settings are purged with the delete action")
	for _, column := range []string{"ca_id", "status", "legacy_ski", "signer_serial_number", "signer_key_id"} {
		require.NotNil(t, settings.GetFilterableField(column), column)
	}
	require.Nil(t, settings.GetFilterableField("crl_signer_certificate_serial_number"))
	require.Nil(t, settings.GetFilterableField("signer_engine_id"), "C2 drops the column: the key id names the key")

	// Filters and relation joins are emitted as raw SQL on these columns, so a name the table does not have makes
	// every request under a policy that uses it fail.
	columns := crlSettingsMigrationColumns(t)
	for _, f := range settings.Filterable {
		require.Contains(t, columns, f.Column, "filterable column")
	}
	// One relation per foreign key of the migration: crl_settings_signer_cert_fk and crl_settings_signer_key_fk.
	targets := map[string]string{}
	for _, rel := range settings.Relations {
		targets[rel.ForeignKey] = rel.TargetEntity
	}
	require.Equal(t, map[string]string{"signer_serial_number": "certificate", "signer_key_id": "kms_key"}, targets)
	for _, rel := range settings.Relations {
		require.Contains(t, columns, rel.ForeignKey, "foreign key of relation %s", rel.Name)
	}

	_, err = registry.GetBySchemaEntity("va", "va_role")
	require.Error(t, err, "the va_role entity is gone")
}

// crlSettingsMigrationColumns returns the columns of the crl_settings table as the VA migrations leave it: created by
// 20261111120000, without the column C2 drops.
func crlSettingsMigrationColumns(t *testing.T) []string {
	t.Helper()
	columns := crlSettingsCreatedColumns(t)
	c2, err := os.ReadFile("../../engines/storage/postgres/migrations/va/20261201120000_crl_settings_signer_object.sql")
	require.NoError(t, err)
	up := strings.Split(string(c2), "-- +goose Down")[0]
	for _, drop := range regexp.MustCompile(`ALTER TABLE crl_settings DROP COLUMN (\w+)`).FindAllStringSubmatch(up, -1) {
		columns = slices.DeleteFunc(columns, func(c string) bool { return c == drop[1] })
	}
	require.NotContains(t, columns, "signer_engine_id")
	return columns
}

func crlSettingsCreatedColumns(t *testing.T) []string {
	t.Helper()
	sql, err := os.ReadFile("../../engines/storage/postgres/migrations/va/20261111120000_crl_settings.sql")
	require.NoError(t, err)
	table := regexp.MustCompile(`(?s)CREATE TABLE crl_settings \((.*?)\n \);`).FindSubmatch(sql)
	require.NotNil(t, table, "CREATE TABLE crl_settings not found in the migration")
	var columns []string
	for _, line := range strings.Split(string(table[1]), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] == "CONSTRAINT" {
			continue
		}
		columns = append(columns, fields[0])
	}
	require.Contains(t, columns, "ca_id")
	return columns
}

// A KMS key is a row of kms.kms_keys_view, read aliased to its table (managed_objects) like certificates_view, and is
// addressed by its id alone (C2). engine_key_id is internal: no policy filters on it (D13).
func TestKMSKeyColumnContract(t *testing.T) {
	registry, err := PKISchemas()
	require.NoError(t, err)
	key, err := registry.GetBySchemaEntity("kms", "kms_key")
	require.NoError(t, err)
	require.Equal(t, []string{"id"}, key.PrimaryKeys)
	require.Equal(t, "managed_objects", key.TableName)
	require.Equal(t, []string{"kms_keys_view"}, key.ViewTables)
	require.Empty(t, key.Relations)

	columns := kmsKeysViewColumns(t)
	filterable := []string{}
	for _, f := range key.Filterable {
		require.Contains(t, columns, f.Column, "filterable column")
		filterable = append(filterable, f.Column)
	}
	require.ElementsMatch(t, []string{"id", "public_key_id", "digest", "metadata", "name", "algorithm", "size", "creation_ts",
		"engine_id", "aliases", "has_private_key", "tags", "object_type", "state", "cryptographic_usage_mask"}, filterable)
	require.Equal(t, "int", key.GetFilterableField("cryptographic_usage_mask").Type)

	// Relations to a KMS key join on its id.
	for _, entity := range [][2]string{{"ca", "certificate"}, {"va", "crl_settings"}} {
		definition, err := registry.GetBySchemaEntity(entity[0], entity[1])
		require.NoError(t, err)
		require.True(t, slices.ContainsFunc(definition.Relations, func(r engine.RelationConfig) bool { return r.TargetEntity == "kms_key" }), entity[1])
	}
}

// kmsKeysViewColumns returns the columns of kms.kms_keys_view as the C2 migration creates it.
func kmsKeysViewColumns(t *testing.T) []string {
	t.Helper()
	src, err := os.ReadFile("../../engines/storage/postgres/migrations/kms/20261201100000_managed_objects.go")
	require.NoError(t, err)
	view := regexp.MustCompile(`(?s)CREATE VIEW kms_keys_view AS\n(.*?)\nFROM managed_objects o`).FindSubmatch(src)
	require.NotNil(t, view, "CREATE VIEW kms_keys_view not found in the migration")
	alias := regexp.MustCompile(`AS (\w+),?$`)
	plain := regexp.MustCompile(`^(?:SELECT )?o\.(\w+),?$`)
	var columns []string
	for _, line := range strings.Split(string(view[1]), "\n") {
		line = strings.TrimSpace(line)
		if m := alias.FindStringSubmatch(line); m != nil {
			columns = append(columns, m[1])
		} else if m := plain.FindStringSubmatch(line); m != nil {
			columns = append(columns, m[1])
		}
	}
	require.Contains(t, columns, "id")
	require.Contains(t, columns, "tags")
	return columns
}
