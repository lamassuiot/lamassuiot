package store

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"strings"
	"time"

	authzconfig "github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/dbprovider"
	authzgorm "github.com/lamassuiot/lamassuiot/v4/connectors/authz/sdk/gorm"
	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	oraclestorage "github.com/lamassuiot/lamassuiot/v4/engines/storage/oracle"
	"github.com/pressly/goose/v3"
	"github.com/sirupsen/logrus"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
)

//go:embed oracle_migrations/*.sql
var embedOracleMigrations embed.FS

func init() {
	dbprovider.Register("oracle", oracleProvider{})
	dbprovider.RegisterListFilters("oracle", oracleListFilters{})
}

// oracleProvider stores Authz data in, and resolves entities from, an Oracle
// database. The connected user owns the schema.
type oracleProvider struct{}

func (oracleProvider) Open(log *logrus.Entry, cfg cconfig.PluggableStorageEngine, gormLogger logger.Interface, purpose string) (*gorm.DB, error) {
	purpose = "Oracle " + purpose
	oracleCfg, err := authzconfig.DecodeOracleDBConfig(cfg.Config)
	if err != nil {
		return nil, fmt.Errorf("failed to decode %s config: %w", purpose, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := oraclestorage.OpenDatabaseWithOptions(ctx, oraclestorage.ConnectionOptions{
		ConnectString:   oracleCfg.ConnectString,
		Username:        oracleCfg.Username,
		Password:        oracleCfg.Password,
		MaxOpenConns:    oracleCfg.MaxOpenConns,
		MaxIdleConns:    oracleCfg.MaxIdleConns,
		ConnMaxLifetime: oracleCfg.ConnMaxLifetime,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to connect to %s: %w", purpose, err)
	}
	db, err := oraclestorage.OpenGORM(pool)
	if err != nil {
		_ = pool.Close()
		return nil, err
	}
	if err := db.Use(authzgorm.NewOracleAuthzGormPlugin()); err != nil {
		_ = pool.Close()
		return nil, fmt.Errorf("failed to register Oracle authz gorm plugin: %w", err)
	}
	db.Logger = gormLogger
	log.Infof("Connected to %s as %s", purpose, oracleCfg.Username)
	return db, nil
}

// MigrationSchema returns no schema: Oracle runs the migrations in the
// connected user's schema, so a configured schema must name that user.
func (oracleProvider) MigrationSchema(cfg map[string]any) (string, error) {
	oracleCfg, err := authzconfig.DecodeOracleDBConfig(cfg)
	if err != nil {
		return "", fmt.Errorf("failed to decode Oracle Authz database config: %w", err)
	}
	if schema, ok := cfg["schema"].(string); ok && schema != "" && !strings.EqualFold(schema, oracleCfg.Username) {
		return "", fmt.Errorf("Oracle Authz schema %q must match the configured username %q", schema, oracleCfg.Username)
	}
	return "", nil
}

func (oracleProvider) NewMigrator(db *sql.DB, schema string) (*goose.Provider, error) {
	if schema != "" {
		return nil, fmt.Errorf("Oracle Authz migrations run in the connected user's schema; schema must be empty")
	}
	sub, err := fs.Sub(embedOracleMigrations, "oracle_migrations")
	if err != nil {
		return nil, fmt.Errorf("prepare embedded migrations: %w", err)
	}
	migrator, err := goose.NewProvider(goose.DialectCustom, db, sub,
		goose.WithStore(newOracleMigrationStore()), goose.WithIsolateDDL(true))
	if err != nil {
		return nil, fmt.Errorf("create Oracle goose provider: %w", err)
	}
	return migrator, nil
}

func (oracleProvider) Up(ctx context.Context, db *sql.DB, migrator *goose.Provider, limit int64) ([]*goose.MigrationResult, error) {
	return upOracle(ctx, db, migrator, limit)
}

// oracleListFilters evaluates Authz list filters with the Oracle storage
// engine's semantics.
type oracleListFilters struct{}

func (oracleListFilters) ParseTime(value string) (time.Time, error) {
	return oraclestorage.ParseFilterTime(value)
}

func (oracleListFilters) StringArrayContains(column clause.Column, value string, ignoreCase bool) clause.Expression {
	return oraclestorage.JSONStringArrayContains(column, value, ignoreCase)
}

func (oracleListFilters) JSONPath(expression string, column clause.Column) (clause.Expression, error) {
	return oraclestorage.CompileJSONPathPredicate(expression, column)
}
