package dbprovider

import (
	"context"
	"database/sql"
	"testing"
	"time"

	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/pressly/goose/v3"
	"github.com/sirupsen/logrus"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
)

type fakeProvider struct{}

func (fakeProvider) Open(*logrus.Entry, cconfig.PluggableStorageEngine, logger.Interface, string) (*gorm.DB, error) {
	return nil, nil
}
func (fakeProvider) MigrationSchema(map[string]any) (string, error) { return "", nil }
func (fakeProvider) NewMigrator(*sql.DB, string) (*goose.Provider, error) {
	return nil, nil
}
func (fakeProvider) Up(context.Context, *sql.DB, *goose.Provider, int64) ([]*goose.MigrationResult, error) {
	return nil, nil
}

type fakeFilters struct{}

func (fakeFilters) ParseTime(string) (time.Time, error) { return time.Time{}, nil }
func (fakeFilters) StringArrayContains(clause.Column, string, bool) clause.Expression {
	return clause.Expr{}
}
func (fakeFilters) JSONPath(string, clause.Column) (clause.Expression, error) {
	return clause.Expr{}, nil
}

func TestLookupFindsRegisteredProviderIgnoringCaseAndSpaces(t *testing.T) {
	t.Cleanup(resetForTest())
	p := fakeProvider{}
	Register("Fake", p)

	got, ok := Lookup("  FAKE ")
	if !ok {
		t.Fatal("Lookup did not find the registered provider")
	}
	if got != p {
		t.Fatalf("Lookup returned %v, want the registered provider", got)
	}
}

func TestLookupReportsUnknownProvider(t *testing.T) {
	t.Cleanup(resetForTest())
	if _, ok := Lookup("mysql"); ok {
		t.Fatal("Lookup found a provider that was never registered")
	}
}

func TestSupportedListsPostgresAndRegisteredProvidersSorted(t *testing.T) {
	t.Cleanup(resetForTest())
	Register("zeta", fakeProvider{})
	Register("alpha", fakeProvider{})

	if got, want := Supported(), "postgres, alpha, zeta"; got != want {
		t.Fatalf("Supported() = %q, want %q", got, want)
	}
}

func TestListFiltersForFindsFiltersByDialectorName(t *testing.T) {
	t.Cleanup(resetForTest())
	f := fakeFilters{}
	RegisterListFilters("fake", f)

	got, ok := ListFiltersFor("fake")
	if !ok || got != f {
		t.Fatalf("ListFiltersFor(fake) = %v, %v; want the registered filters", got, ok)
	}
	if _, ok := ListFiltersFor("postgres"); ok {
		t.Fatal("ListFiltersFor found filters for a dialector that registered none")
	}
}
