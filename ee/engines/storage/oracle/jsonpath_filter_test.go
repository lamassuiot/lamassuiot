// SPDX-License-Identifier: LicenseRef-Lamassu-Enterprise

package oracle

import (
	"database/sql"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/lamassuiot/lamassuiot/v4/ee/engines/storage/oracle/dialect"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func TestCompileJSONPredicate(t *testing.T) {
	// scalarOrItems is the shape the compiler emits for a comparison: it
	// matches a scalar value, or any item when the value is an array (lax mode).
	scalarOrItems := func(path, predicate string) string {
		return `'` + path + `?(((@.type() != "array" && ` + predicate + `) || (@.type() == "array" && exists(@[*]?(` + predicate + `)))))'`
	}
	tests := []struct {
		name, input string
		wantSQL     []string
		wantValues  []any
	}{
		{"string equality", `$.environment == "production"`, []string{scalarOrItems(`$."environment"`, `(@.type() == "string" && @.stringOnly() == $v0)`), `AS "v0" ERROR ON ERROR)`}, []any{"production"}},
		{"string inequality also matches null", `$.environment != "production"`, []string{scalarOrItems(`$."environment"`, `(@.type() == "null" || (@.type() == "string" && @.stringOnly() != $v0))`)}, []any{"production"}},
		{"boolean and numeric", `$.critical == true && $.rotation_days > 30`, []string{
			scalarOrItems(`$."critical"`, `(@.type() == "boolean" && @.booleanOnly() == true)`),
			`ERROR ON ERROR) AND JSON_EXISTS(`,
			scalarOrItems(`$."rotation_days"`, `(@.type() == "number" && @.numberOnly() > $v0)`),
		}, []any{"+3.0E+01"}},
		{"numeric less than", `$.rotation_days < 30`, []string{scalarOrItems(`$."rotation_days"`, `(@.type() == "number" && @.numberOnly() < $v0)`)}, []any{"+3.0E+01"}},
		{"numeric less than or equal", `$.rotation_days <= 30`, []string{scalarOrItems(`$."rotation_days"`, `(@.type() == "number" && @.numberOnly() <= $v0)`)}, []any{"+3.0E+01"}},
		{"numeric greater than or equal", `$.rotation_days >= 30`, []string{scalarOrItems(`$."rotation_days"`, `(@.type() == "number" && @.numberOnly() >= $v0)`)}, []any{"+3.0E+01"}},
		{"null comparison", `$.optional == null`, []string{scalarOrItems(`$."optional"`, `(@.type() == "null" && @ == null)`)}, nil},
		// PostgreSQL only orders values of the same type, so ordering against
		// null can only consider null values (and never matches).
		{"ordering against null only considers null values", `$.value < null`, []string{scalarOrItems(`$."value"`, `(@.type() == "null" && @ < null)`)}, nil},
		{"literal left comparison", `30 < $.rotation_days`, []string{scalarOrItems(`$."rotation_days"`, `(@.type() == "number" && @.numberOnly() > $v0)`)}, []any{"+3.0E+01"}},
		{"or", `$.environment == "production" || $.environment == "staging"`, []string{
			`(JSON_EXISTS(`, `ERROR ON ERROR) OR JSON_EXISTS(`,
			scalarOrItems(`$."environment"`, `(@.type() == "string" && @.stringOnly() == $v0)`),
		}, []any{"production", "staging"}},
		{"starts with", `$.region starts with "us-"`, []string{scalarOrItems(`$."region"`, `@.stringOnly() starts with $v0`)}, []any{"us-"}},
		{"array index", `$.items[0].enabled == true`, []string{scalarOrItems(`$."items"[0]."enabled"`, `(@.type() == "boolean" && @.booleanOnly() == true)`)}, nil},
		{"array last", `$.items[last].enabled == true`, []string{scalarOrItems(`$."items"[last]."enabled"`, `(@.type() == "boolean" && @.booleanOnly() == true)`)}, nil},
		{"negative array index is out of range", `$.items[-2].enabled == true`, []string{`'$."items"[last+1]."enabled"?(`}, nil},
		{"array range", `$.items[0 to 2].enabled == true`, []string{scalarOrItems(`$."items"[0 to 2]."enabled"`, `(@.type() == "boolean" && @.booleanOnly() == true)`)}, nil},
		{"quoted key", `$."odd key" == "value"`, []string{scalarOrItems(`$."odd key"`, `(@.type() == "string" && @.stringOnly() == $v0)`)}, []any{"value"}},
		{"numeric item method", `$."temperature c".number() >= 24`, []string{`'$."temperature c"?(@.number() >= $v0)'`}, []any{"+2.4E+01"}},
		{"empty string is inlined", `$.name == ""`, []string{scalarOrItems(`$."name"`, `(@.type() == "string" && @.stringOnly() == "")`)}, nil},
		{"exists function", `$.active == true || exists($.serial_number)`, []string{
			scalarOrItems(`$."active"`, `(@.type() == "boolean" && @.booleanOnly() == true)`),
			`ERROR ON ERROR) OR JSON_EXISTS(`, `'$."serial_number"' ERROR ON ERROR))`,
		}, nil},
		{"nested array string filter", `exists($.tags[*] ? (@ == "production"))`, []string{`'$."tags"[*]?((@.type() == "string" && @.stringOnly() == $v0))'`}, []any{"production"}},
		{"nested array numeric filter", `exists($.ports[*]?(@ > 8000))`, []string{`'$."ports"[*]?((@.type() == "number" && @.numberOnly() > $v0))'`}, []any{"+8.0E+03"}},
		{"not exists", `$.active == false && !exists($.deleted_at)`, []string{
			scalarOrItems(`$."active"`, `(@.type() == "boolean" && @.booleanOnly() == false)`),
			`ERROR ON ERROR) AND NOT (JSON_EXISTS(`, `'$."deleted_at"' ERROR ON ERROR)))`,
		}, nil},
		{"in list", `$.status in ("ACTIVE", "PENDING")`, []string{
			scalarOrItems(`$."status"`, `((@.type() == "string" && @.stringOnly() == $v0) || (@.type() == "string" && @.stringOnly() == $v1))`),
			`AS "v0",`, `AS "v1" ERROR ON ERROR)`,
		}, []any{"ACTIVE", "PENDING"}},
		{"substring", `$.description has substring "gateway"`, []string{scalarOrItems(`$."description"`, `@.stringOnly() has substring $v0`)}, []any{"gateway"}},
		{"regex", `$.hostname like_regex "^api.*"`, []string{scalarOrItems(`$."hostname"`, `@.stringOnly() like_regex $v0`)}, []any{"^api.*"}},
		{"case insensitive regex", `$.description like_regex "PRODUCTION" flag "i"`, []string{scalarOrItems(`$."description"`, `@.stringOnly() ci_like_regex $v0`)}, []any{"PRODUCTION"}},
		{"quoted regex uses literal substring semantics", `$.description like_regex "a.b" flag "q"`, []string{scalarOrItems(`$."description"`, `@.stringOnly() has substring $v0`)}, []any{"a.b"}},
		{"quoted regex ignores multiline flag", `$.description like_regex "^a" flag "qm"`, []string{scalarOrItems(`$."description"`, `@.stringOnly() has substring $v0`)}, []any{"^a"}},
		{"quoted case insensitive regex escapes metacharacters", `$.description like_regex "a.b" flag "iq"`, []string{scalarOrItems(`$."description"`, `@.stringOnly() ci_like_regex $v0`)}, []any{`a\.b`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			expr, err := compileJSONPredicate(tt.input, clause.Column{Table: clause.CurrentTable, Name: "metadata"})
			if err != nil {
				t.Fatal(err)
			}
			got := expr.(jsonPredicateExpression)
			for _, want := range tt.wantSQL {
				if !strings.Contains(got.sql, want) {
					t.Errorf("compiled SQL is missing %q:\n%s", want, got.sql)
				}
			}
			if !reflect.DeepEqual(got.values, tt.wantValues) {
				t.Errorf("bound values=%v, want %v", got.values, tt.wantValues)
			}
		})
	}
}

func TestEmptyStringJSONArrayPredicatesAvoidOracleNullBinding(t *testing.T) {
	db, err := gorm.Open(dialect.Dialector{Conn: &sql.DB{}}, &gorm.Config{DryRun: true, DisableAutomaticPing: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, expr := range []clause.Expression{
		jsonArrayContains{column: clause.Column{Name: "tags"}, value: ""},
		jsonArrayContainsIgnoreCase{column: clause.Column{Name: "tags"}, value: ""},
	} {
		stmt := &gorm.Statement{DB: db, Table: "DEVICES", Clauses: make(map[string]clause.Clause)}
		stmt.AddClause(clause.Where{Exprs: []clause.Expression{expr}})
		stmt.Build("WHERE")
		if !strings.Contains(stmt.SQL.String(), `$[*]?(@ == "")`) || strings.Contains(stmt.SQL.String(), "PASSING") || len(stmt.Vars) != 0 {
			t.Errorf("empty string predicate changed through SQL NULL binding: sql=%q vars=%v", stmt.SQL.String(), stmt.Vars)
		}
	}
}

func TestCompileJSONPredicateRejectsUnsupportedAndKeepsStringsBound(t *testing.T) {
	for _, input := range []string{
		`$.field; DROP TABLE devices`,
		`$.field == "x" OR true`,
		`$.items[?(@.key == "x")]`,
		`$.items[last+1].enabled == true`,
		`$.field == "unterminated`,
		`$.left == $.right`,
		`$.left.number() < $.right`,
		`$.left.number() < $.right.string()`,
		`$.field like_regex "x" flag "m"`,
		`$.field like_regex "x" flag "s"`,
	} {
		if _, err := compileJSONPredicate(input, clause.Column{Name: "metadata"}); err == nil {
			t.Errorf("accepted unsupported JSONPath %q", input)
		}
	}
	expr, err := compileJSONPredicate(`$.name == "x' OR 1=1 --"`, clause.Column{Name: "metadata"})
	if err != nil {
		t.Fatal(err)
	}
	got := expr.(jsonPredicateExpression)
	if strings.Contains(got.sql, "OR 1=1") || !reflect.DeepEqual(got.values, []any{"x' OR 1=1 --"}) {
		t.Fatalf("untrusted text was not kept as a bound value: SQL=%q values=%v", got.sql, got.values)
	}

	pathExpr, err := compileJSONPredicate(`$.left.number() < $.right.number()`, clause.Column{Name: "metadata"})
	if err != nil {
		t.Fatal(err)
	}
	pathPredicate := pathExpr.(jsonPredicateExpression)
	if !strings.Contains(pathPredicate.sql, `JSON_VALUE(`) || !strings.Contains(pathPredicate.sql, ` < JSON_VALUE(`) {
		t.Fatalf("typed path comparison was not preserved: %q", pathPredicate.sql)
	}
}

func TestCompileJSONPredicateAllowsLongBoundStringValues(t *testing.T) {
	input := `$.field == "` + strings.Repeat("x", 1000) + `"`
	expr, err := compileJSONPredicate(input, clause.Column{Name: "metadata"})
	if err != nil {
		t.Fatalf("compile long string predicate: %v", err)
	}
	got := expr.(jsonPredicateExpression)
	if len(got.values) != 1 || got.values[0] != strings.Repeat("x", 1000) {
		t.Fatalf("long string literal was not retained as a bind: %d values", len(got.values))
	}
}

// A short filter must not expand into a huge SQL string before the size limit
// rejects it: negating an in list repeats the path once per item, and chains
// of && and || concatenate everything built so far.
func TestCompileJSONPredicateRejectsOversizedExpansionEarly(t *testing.T) {
	longPath := "$" + strings.Repeat(".a", 7000)
	for name, input := range map[string]string{
		"negated in list repeats a long path": "!(" + longPath + " in (" + strings.TrimSuffix(strings.Repeat("1,", 8000), ",") + "))",
		"long or chain":                       strings.TrimSuffix(strings.Repeat(`$.a == 1 || `, 2700), " || "),
		"long negated and chain":              "!(" + strings.TrimSuffix(strings.Repeat(`$.a == 1 && `, 2700), " && ") + ")",
	} {
		t.Run(name, func(t *testing.T) {
			if len(input) > maxOracleJSONPathBytes {
				t.Fatalf("input is %d bytes, above the %d byte input limit", len(input), maxOracleJSONPathBytes)
			}
			start := time.Now()
			_, err := compileJSONPredicate(input, clause.Column{Name: "metadata"})
			elapsed := time.Since(start)
			if err == nil {
				t.Fatal("oversized compiled predicate was accepted")
			}
			if elapsed > time.Second {
				t.Fatalf("rejecting the oversized predicate took %v", elapsed)
			}
		})
	}
}

func TestCompileJSONPredicateNegationPreservesUnknownSemantics(t *testing.T) {
	for _, tc := range []struct {
		input  string
		checks []string
		values []any
	}{
		// No item may compare true or unknown (a non-null value of another type).
		{`!($.field == "x")`, []string{`NOT (JSON_EXISTS`, `'$."field"?(`, `exists(@[*]?(`, `@."field".stringOnly() == $v0`, `@."field".type() != "string" && @."field".type() != "null"`}, []any{"x"}},
		{`!($.field < 2)`, []string{`NOT (JSON_EXISTS`, `@."field".numberOnly() < $v0`, `@."field".type() != "number" && @."field".type() != "null"`}, []any{"+2.0E+00"}},
		{`!($.field starts with "x")`, []string{`NOT (JSON_EXISTS`, `@."field".stringOnly() starts with $v0 || (@."field".type() != "string")`}, []any{"x"}},
		{`!($.field in ("x", "y"))`, []string{`NOT (JSON_EXISTS`, ` AND NOT (JSON_EXISTS`, `== $v0`}, []any{"x", "y"}},
		{`!( $.a == "x" || $.b == "y" )`, []string{`exists@."a"`, `exists@."b"`, ` AND `}, []any{"x", "y"}},
		// Comparisons with null are never unknown.
		{`!($.field == null)`, []string{`NOT (JSON_EXISTS`, `@."field".type() == "null"`}, nil},
		{`!exists($.field)`, []string{`NOT (JSON_EXISTS`}, nil},
	} {
		t.Run(tc.input, func(t *testing.T) {
			expr, err := compileJSONPredicate(tc.input, clause.Column{Name: "metadata"})
			if err != nil {
				t.Fatal(err)
			}
			got := expr.(jsonPredicateExpression)
			for _, check := range tc.checks {
				check = strings.ReplaceAll(check, `exists@."field"`, `JSON_EXISTS`)
				check = strings.ReplaceAll(check, `exists@."a"`, `JSON_EXISTS`)
				check = strings.ReplaceAll(check, `exists@."b"`, `JSON_EXISTS`)
				check = strings.ReplaceAll(check, `@."field".stringOnly()`, `@.stringOnly()`)
				check = strings.ReplaceAll(check, `@."field".numberOnly()`, `@.numberOnly()`)
				check = strings.ReplaceAll(check, `@."field".type()`, `@.type()`)
				if !strings.Contains(got.sql, check) {
					t.Errorf("compiled predicate %q missing %q", got.sql, check)
				}
			}
			if !reflect.DeepEqual(got.values, tc.values) {
				t.Errorf("compiled binds=%v, want %v", got.values, tc.values)
			}
		})
	}
	if _, err := compileJSONPredicate(`!($.left == $.right)`, clause.Column{Name: "metadata"}); err == nil {
		t.Fatal("accepted negated path-to-path comparison")
	}
}

func TestJSONPredicateBuildsOraclePassingClause(t *testing.T) {
	db, err := gorm.Open(dialect.Dialector{Conn: &sql.DB{}}, &gorm.Config{DryRun: true, DisableAutomaticPing: true})
	if err != nil {
		t.Fatal(err)
	}
	stmt := &gorm.Statement{DB: db, Table: "DEVICES", Clauses: make(map[string]clause.Clause)}
	expr, err := compileJSONPredicate(`$.environment == "production"`, clause.Column{Table: clause.CurrentTable, Name: "metadata"})
	if err != nil {
		t.Fatal(err)
	}
	stmt.AddClause(clause.Where{Exprs: []clause.Expression{expr}})
	stmt.Build("WHERE")
	sqlText := stmt.SQL.String()
	for _, expected := range []string{"JSON_EXISTS", `@.type() == "string"`, `@.stringOnly() == $v0`, "PASSING", `AS "v0"`, "ERROR ON ERROR"} {
		if !strings.Contains(sqlText, expected) {
			t.Errorf("generated SQL %q missing %q", sqlText, expected)
		}
	}
	if !reflect.DeepEqual(stmt.Vars, []any{"production"}) {
		t.Fatalf("PASSING variables=%v", stmt.Vars)
	}
}

func TestJSONPredicateBindsExactOracleNumbers(t *testing.T) {
	db, err := gorm.Open(dialect.Dialector{Conn: &sql.DB{}}, &gorm.Config{DryRun: true, DisableAutomaticPing: true})
	if err != nil {
		t.Fatal(err)
	}
	expr, err := compileJSONPredicate(`$.count == 9007199254740993`, clause.Column{Table: clause.CurrentTable, Name: "metadata"})
	if err != nil {
		t.Fatal(err)
	}
	stmt := &gorm.Statement{DB: db, Table: "KMS_KEYS", Clauses: make(map[string]clause.Clause)}
	stmt.AddClause(clause.Where{Exprs: []clause.Expression{expr}})
	stmt.Build("WHERE")
	if !reflect.DeepEqual(stmt.Vars, []any{"+9.007199254740993E+15"}) {
		t.Fatalf("numeric PASSING bind lost precision: %v", stmt.Vars)
	}
	for _, expected := range []string{"TO_NUMBER(", "FMS9D999999999999999EEEE", "NLS_NUMERIC_CHARACTERS=''.,''"} {
		if !strings.Contains(stmt.SQL.String(), expected) {
			t.Errorf("generated SQL %q missing %q", stmt.SQL.String(), expected)
		}
	}
}

func TestOracleJSONNumberBindingLimits(t *testing.T) {
	tests := []struct {
		input, value, format string
		wantError            bool
	}{
		{"1.2300e-2", "+1.23E-02", "FMS9D99EEEE", false},
		{"0", "+0.0E+00", "FMS9D9EEEE", false},
		{"-0.0", "+0.0E+00", "FMS9D9EEEE", false},
		{"123456789012345678901234567890123456789", "", "", true},
		{"1e126", "", "", true},
		{"1e-131", "", "", true},
		{"1e999999999999999999999", "", "", true},
	}
	for _, tc := range tests {
		value, format, err := oracleJSONNumberBinding(tc.input)
		if (err != nil) != tc.wantError || value != tc.value || format != tc.format {
			t.Errorf("oracleJSONNumberBinding(%q)=(%q,%q,%v), want (%q,%q,error=%v)", tc.input, value, format, err, tc.value, tc.format, tc.wantError)
		}
	}
}

// Oracle accepts member names such as a-b or 1abc only when quoted. The base
// path of a predicate must be quoted like every other path the compiler emits.
func TestCompileJSONPredicateQuotesPredicateBasePath(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{`$.app-name == "x"`, `'$."app-name"?(`},
		{`$.1st == "x"`, `'$."1st"?(`},
		{`$.a.b-c[0] == "x"`, `'$."a"."b-c"[0]?(`},
		{`$."a b" == "x"`, `'$."a b"?(`},
		{`!($.app-name starts with "x")`, `'$."app-name"?(`},
	} {
		expression, err := compileJSONPredicate(tc.input, clause.Column{Name: "metadata"})
		if err != nil {
			t.Fatalf("%s: %v", tc.input, err)
		}
		sql := expression.(jsonPredicateExpression).sql
		if !strings.Contains(sql, tc.want) {
			t.Errorf("%s: SQL %q does not contain %q", tc.input, sql, tc.want)
		}
		if strings.Contains(sql, `'$.app-name`) || strings.Contains(sql, `'$.1st`) {
			t.Errorf("%s: SQL %q contains an unquoted member name", tc.input, sql)
		}
	}
}

// PostgreSQL lax mode is the filter contract (RFC-002). These checks pin the
// SQL/JSON shapes that reproduce it on Oracle; the device-manager assembler
// test TestDeviceMetadataJsonPathContract runs them against a database.
func TestCompileJSONPredicateFollowsPostgreSQLLaxSemantics(t *testing.T) {
	for _, tc := range []struct{ input, want, notWant string }{
		// Arrays are unwrapped one level before comparing, inside the filter:
		// Oracle mishandles a subscript followed by [*] on scalars.
		{`$.env == "prod"`, `'$."env"?(((@.type() != "array" && `, `'$."env"[*]`},
		{`$.env == "prod"`, `(@.type() == "array" && exists(@[*]?(`, ""},
		{`$.matrix[*] == 1`, `'$."matrix"[*]?(`, ""},
		{`$.priority[0] == 10`, `'$."priority"[0]?(`, `[0][*]`},
		{`$.env in ("a", "b")`, `exists(@[*]?(`, ""},
		// An item method fixes the compared value: no unwrapping.
		{`$.tags.size() == 0`, `'$."tags"?(@.size() == $v0)`, `exists(@[*]`},
		// Negative subscripts are out of range; ranges are clamped at 0.
		{`$.tags[-1] == "b"`, `'$."tags"[last+1]?(`, ""},
		{`$.tags[-2 to 1] == "b"`, `'$."tags"[0 to 1]?(`, ""},
		{`$.tags[0 to -1] == "b"`, `'$."tags"[last+1]?(`, ""},
		{`$.tags[0, -3] == "b"`, `'$."tags"[0, last+1]?(`, ""},
		{`$.tags[last-1] == "b"`, `'$."tags"[last-1]?(`, ""},
		// Member wildcards.
		{`$.* == "svc"`, `'$.*?(`, ""},
		{`$.nested.*.deep == "y"`, `'$."nested".*."deep"?(`, ""},
		// Any non-null value differs from null.
		{`$.env != null`, `@.type() != "null"`, `@ != null`},
	} {
		expression, err := compileJSONPredicate(tc.input, clause.Column{Name: "metadata"})
		if err != nil {
			t.Errorf("%s: %v", tc.input, err)
			continue
		}
		sql := expression.(jsonPredicateExpression).sql
		if !strings.Contains(sql, tc.want) {
			t.Errorf("%s: SQL %q does not contain %q", tc.input, sql, tc.want)
		}
		if tc.notWant != "" && strings.Contains(sql, tc.notWant) {
			t.Errorf("%s: SQL %q contains %q", tc.input, sql, tc.notWant)
		}
	}
}
