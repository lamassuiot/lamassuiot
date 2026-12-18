// Package dbprovider holds the database providers that Authz can use besides
// PostgreSQL, which Authz supports on its own. A provider registers itself
// from an init function, so Authz never imports it directly.
//
// This package must not import any other Authz package: providers depend on
// it, and Authz's internal tests import the providers.
package dbprovider

import (
	"context"
	"database/sql"
	"sort"
	"strings"
	"sync"
	"time"

	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/pressly/goose/v3"
	"github.com/sirupsen/logrus"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
)

// Provider is a database that Authz can store its data in and resolve
// entities from.
type Provider interface {
	// Open connects to the database described by cfg, with the provider's
	// Authz GORM plugin installed and gormLogger as the GORM logger. purpose
	// names the connection in errors and logs.
	Open(log *logrus.Entry, cfg cconfig.PluggableStorageEngine, gormLogger logger.Interface, purpose string) (*gorm.DB, error)
	// MigrationSchema validates cfg and returns the schema that the Authz
	// migrations run in.
	MigrationSchema(cfg map[string]any) (string, error)
	// NewMigrator returns a goose provider over the provider's Authz
	// migrations, with its own version tracking.
	NewMigrator(db *sql.DB, schema string) (*goose.Provider, error)
	// Up applies the pending migrations up to and including limit.
	Up(ctx context.Context, db *sql.DB, migrator *goose.Provider, limit int64) ([]*goose.MigrationResult, error)
}

// ListFilters builds the dialect-specific filter predicates used when Authz
// lists its own rows on a database without the PostgreSQL query engine.
type ListFilters interface {
	ParseTime(value string) (time.Time, error)
	StringArrayContains(column clause.Column, value string, ignoreCase bool) clause.Expression
	JSONPath(expression string, column clause.Column) (clause.Expression, error)
}

var (
	mu          sync.RWMutex
	providers   = map[string]Provider{}
	listFilters = map[string]ListFilters{}
)

func normalize(name string) string { return strings.ToLower(strings.TrimSpace(name)) }

// Register makes p available under name. Names are case-insensitive.
func Register(name string, p Provider) {
	mu.Lock()
	defer mu.Unlock()
	providers[normalize(name)] = p
}

// Lookup returns the provider registered under name.
func Lookup(name string) (Provider, bool) {
	mu.RLock()
	defer mu.RUnlock()
	p, ok := providers[normalize(name)]
	return p, ok
}

// Supported lists the provider names Authz accepts, for error messages:
// postgres first, then the registered providers in alphabetical order.
func Supported() string {
	mu.RLock()
	names := make([]string, 0, len(providers))
	for name := range providers {
		names = append(names, name)
	}
	mu.RUnlock()
	sort.Strings(names)
	return strings.Join(append([]string{"postgres"}, names...), ", ")
}

// RegisterListFilters makes f available for connections whose GORM dialector
// is named dialector.
func RegisterListFilters(dialector string, f ListFilters) {
	mu.Lock()
	defer mu.Unlock()
	listFilters[dialector] = f
}

// ListFiltersFor returns the filters registered for a GORM dialector name.
func ListFiltersFor(dialector string) (ListFilters, bool) {
	mu.RLock()
	defer mu.RUnlock()
	f, ok := listFilters[dialector]
	return f, ok
}
