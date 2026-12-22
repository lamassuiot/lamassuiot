package controllers

import (
	"net/http"
	"net/url"
	"testing"

	corequery "github.com/lamassuiot/lamassuiot/v4/core/pkg/query"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
)

func TestFilterQuery_SubjectKeyID(t *testing.T) {
	req := &http.Request{}
	req.URL = &url.URL{}
	q := req.URL.Query()
	q.Add("filter", "subject_key_id[eq]ABC123")
	req.URL.RawQuery = q.Encode()

	qp, err := corequery.FilterQuery(req, resources.CertificateFilterableFields)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if qp == nil {
		t.Fatalf("expected QueryParameters, got nil")
	}

	if len(qp.Filters) != 1 {
		t.Fatalf("expected 1 filter, got %d", len(qp.Filters))
	}

	f := qp.Filters[0]
	if f.Field != "subject_key_id" {
		t.Fatalf("expected field 'subject_key_id', got '%s'", f.Field)
	}
	if f.Value != "ABC123" {
		t.Fatalf("expected value 'ABC123', got '%s'", f.Value)
	}
	if f.FilterOperation != resources.StringEqual {
		t.Fatalf("expected operation StringEqual, got %v", f.FilterOperation)
	}
}

func TestFilterQuery_StringIn(t *testing.T) {
	req := &http.Request{}
	req.URL = &url.URL{}
	q := req.URL.Query()
	q.Add("filter", "subject_key_id[in]ABC123,DEF456")
	req.URL.RawQuery = q.Encode()

	qp, err := corequery.FilterQuery(req, resources.CertificateFilterableFields)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if qp == nil {
		t.Fatalf("expected QueryParameters, got nil")
	}

	if len(qp.Filters) != 1 {
		t.Fatalf("expected 1 filter, got %d", len(qp.Filters))
	}

	f := qp.Filters[0]
	if f.Field != "subject_key_id" {
		t.Fatalf("expected field 'subject_key_id', got '%s'", f.Field)
	}
	if f.Value != "ABC123,DEF456" {
		t.Fatalf("expected value 'ABC123,DEF456', got '%s'", f.Value)
	}
	if f.FilterOperation != resources.StringIn {
		t.Fatalf("expected operation StringIn, got %v", f.FilterOperation)
	}
}

func TestFilterQuery_StringInIgnoreCase(t *testing.T) {
	req := &http.Request{}
	req.URL = &url.URL{}
	q := req.URL.Query()
	q.Add("filter", "subject_key_id[in_ic]ABC123,DEF456")
	req.URL.RawQuery = q.Encode()

	qp, err := corequery.FilterQuery(req, resources.CertificateFilterableFields)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if qp == nil {
		t.Fatalf("expected QueryParameters, got nil")
	}

	if len(qp.Filters) != 1 {
		t.Fatalf("expected 1 filter, got %d", len(qp.Filters))
	}

	f := qp.Filters[0]
	if f.Field != "subject_key_id" {
		t.Fatalf("expected field 'subject_key_id', got '%s'", f.Field)
	}
	if f.Value != "ABC123,DEF456" {
		t.Fatalf("expected value 'ABC123,DEF456', got '%s'", f.Value)
	}
	if f.FilterOperation != resources.StringInIgnoreCase {
		t.Fatalf("expected operation StringInIgnoreCase, got %v", f.FilterOperation)
	}
}

func TestFilterQuery_StringArrayContainsIgnoreCase(t *testing.T) {
	req := &http.Request{}
	req.URL = &url.URL{}
	q := req.URL.Query()
	q.Add("filter", "extensions.extended_key_usage[ct_ic]clientauth")
	req.URL.RawQuery = q.Encode()

	qp, err := corequery.FilterQuery(req, resources.CertificateFilterableFields)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if qp == nil {
		t.Fatalf("expected QueryParameters, got nil")
	}

	if len(qp.Filters) != 1 {
		t.Fatalf("expected 1 filter, got %d", len(qp.Filters))
	}

	f := qp.Filters[0]
	if f.Field != "extensions.extended_key_usage" {
		t.Fatalf("expected field 'extensions.extended_key_usage', got '%s'", f.Field)
	}
	if f.Value != "clientauth" {
		t.Fatalf("expected value 'clientauth', got '%s'", f.Value)
	}
	if f.FilterOperation != resources.StringArrayContainsIgnoreCase {
		t.Fatalf("expected operation StringArrayContainsIgnoreCase, got %v", f.FilterOperation)
	}
}

func TestFilterQuery_StringNotIn(t *testing.T) {
	req := &http.Request{}
	req.URL = &url.URL{}
	q := req.URL.Query()
	q.Add("filter", "subject_key_id[nin]ABC123,DEF456")
	req.URL.RawQuery = q.Encode()

	qp, err := corequery.FilterQuery(req, resources.CertificateFilterableFields)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if qp == nil {
		t.Fatalf("expected QueryParameters, got nil")
	}

	if len(qp.Filters) != 1 {
		t.Fatalf("expected 1 filter, got %d", len(qp.Filters))
	}

	f := qp.Filters[0]
	if f.Field != "subject_key_id" {
		t.Fatalf("expected field 'subject_key_id', got '%s'", f.Field)
	}
	if f.Value != "ABC123,DEF456" {
		t.Fatalf("expected value 'ABC123,DEF456', got '%s'", f.Value)
	}
	if f.FilterOperation != resources.StringNotIn {
		t.Fatalf("expected operation StringNotIn, got %v", f.FilterOperation)
	}
}

func TestFilterQuery_StringNotInIgnoreCase(t *testing.T) {
	req := &http.Request{}
	req.URL = &url.URL{}
	q := req.URL.Query()
	q.Add("filter", "subject_key_id[nin_ic]ABC123,DEF456")
	req.URL.RawQuery = q.Encode()

	qp, err := corequery.FilterQuery(req, resources.CertificateFilterableFields)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if qp == nil {
		t.Fatalf("expected QueryParameters, got nil")
	}

	if len(qp.Filters) != 1 {
		t.Fatalf("expected 1 filter, got %d", len(qp.Filters))
	}

	f := qp.Filters[0]
	if f.Field != "subject_key_id" {
		t.Fatalf("expected field 'subject_key_id', got '%s'", f.Field)
	}
	if f.Value != "ABC123,DEF456" {
		t.Fatalf("expected value 'ABC123,DEF456', got '%s'", f.Value)
	}
	if f.FilterOperation != resources.StringNotInIgnoreCase {
		t.Fatalf("expected operation StringNotInIgnoreCase, got %v", f.FilterOperation)
	}
}

func TestFilterQuery_EnumIn(t *testing.T) {
	req := &http.Request{}
	req.URL = &url.URL{}
	q := req.URL.Query()
	q.Add("filter", "status[in]ACTIVE,REVOKED")
	req.URL.RawQuery = q.Encode()

	qp, err := corequery.FilterQuery(req, resources.CertificateFilterableFields)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if qp == nil {
		t.Fatalf("expected QueryParameters, got nil")
	}

	if len(qp.Filters) != 1 {
		t.Fatalf("expected 1 filter, got %d", len(qp.Filters))
	}

	f := qp.Filters[0]
	if f.Field != "status" {
		t.Fatalf("expected field 'status', got '%s'", f.Field)
	}
	if f.Value != "ACTIVE,REVOKED" {
		t.Fatalf("expected value 'ACTIVE,REVOKED', got '%s'", f.Value)
	}
	if f.FilterOperation != resources.EnumIn {
		t.Fatalf("expected operation EnumIn, got %v", f.FilterOperation)
	}
}

func TestFilterQuery_DMSCreationDate(t *testing.T) {
	req := &http.Request{}
	req.URL = &url.URL{}
	q := req.URL.Query()
	q.Add("filter", "creation_date[after]2024-01-01T00:00:00Z")
	req.URL.RawQuery = q.Encode()

	qp, err := corequery.FilterQuery(req, resources.DMSFilterableFields)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if qp == nil {
		t.Fatalf("expected QueryParameters, got nil")
	}

	if len(qp.Filters) != 1 {
		t.Fatalf("expected 1 filter, got %d", len(qp.Filters))
	}

	f := qp.Filters[0]
	if f.Field != "creation_date" {
		t.Fatalf("expected field 'creation_date', got '%s'", f.Field)
	}
	if f.Value != "2024-01-01T00:00:00Z" {
		t.Fatalf("expected value '2024-01-01T00:00:00Z', got '%s'", f.Value)
	}
	if f.FilterOperation != resources.DateAfter {
		t.Fatalf("expected operation DateAfter, got %v", f.FilterOperation)
	}
}

func TestFilterQuery_JsonFilter_SimpleJsonPath(t *testing.T) {
	req := &http.Request{}
	req.URL = &url.URL{}
	q := req.URL.Query()
	q.Add("filter", "metadata[jsonpath]$.environment")
	req.URL.RawQuery = q.Encode()

	qp, err := corequery.FilterQuery(req, resources.KMSFilterableFields)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if qp == nil {
		t.Fatalf("expected QueryParameters, got nil")
	}

	if len(qp.Filters) != 1 {
		t.Fatalf("expected 1 filter, got %d", len(qp.Filters))
	}

	f := qp.Filters[0]
	if f.Field != "metadata" {
		t.Fatalf("expected field 'metadata', got '%s'", f.Field)
	}
	if f.Value != "$.environment" {
		t.Fatalf("expected value '$.environment', got '%s'", f.Value)
	}
	if f.FilterOperation != resources.JsonPathExpression {
		t.Fatalf("expected operation JsonPathExpression, got %v", f.FilterOperation)
	}
}

func TestFilterQuery_JsonFilter_ComplexJsonPathWithURLEncoding(t *testing.T) {
	req := &http.Request{}
	req.URL = &url.URL{}
	q := req.URL.Query()
	// JSONPath expression: $.tags[?(@.key == "production")]
	// URL-encoded: %24.tags%5B%3F%28%40.key%20%3D%3D%20%22production%22%29%5D
	q.Add("filter", "metadata[jsonpath]%24.tags%5B%3F%28%40.key%20%3D%3D%20%22production%22%29%5D")
	req.URL.RawQuery = q.Encode()

	qp, err := corequery.FilterQuery(req, resources.KMSFilterableFields)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if qp == nil {
		t.Fatalf("expected QueryParameters, got nil")
	}

	if len(qp.Filters) != 1 {
		t.Fatalf("expected 1 filter, got %d", len(qp.Filters))
	}

	f := qp.Filters[0]
	if f.Field != "metadata" {
		t.Fatalf("expected field 'metadata', got '%s'", f.Field)
	}
	expectedValue := `$.tags[?(@.key == "production")]`
	if f.Value != expectedValue {
		t.Fatalf("expected value '%s', got '%s'", expectedValue, f.Value)
	}
	if f.FilterOperation != resources.JsonPathExpression {
		t.Fatalf("expected operation JsonPathExpression, got %v", f.FilterOperation)
	}
}

func TestFilterQuery_JsonFilter_InvalidOperand(t *testing.T) {
	req := &http.Request{}
	req.URL = &url.URL{}
	q := req.URL.Query()
	// Use an invalid operand (not "jsonpath")
	q.Add("filter", "metadata[eq]somevalue")
	req.URL.RawQuery = q.Encode()

	qp, err := corequery.FilterQuery(req, resources.KMSFilterableFields)
	if err == nil {
		t.Fatalf("expected error for invalid operand, got nil")
	}
	if qp != nil {
		t.Fatalf("expected nil QueryParameters, got %v", qp)
	}
}

func TestFilterQuery_JsonFilter_MultipleJsonPaths(t *testing.T) {
	req := &http.Request{}
	req.URL = &url.URL{}
	q := req.URL.Query()
	q.Add("filter", "metadata[jsonpath]$.environment")
	q.Add("filter", "metadata[jsonpath]$.region")
	req.URL.RawQuery = q.Encode()

	qp, err := corequery.FilterQuery(req, resources.KMSFilterableFields)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if qp == nil {
		t.Fatalf("expected QueryParameters, got nil")
	}

	if len(qp.Filters) != 2 {
		t.Fatalf("expected 2 filters, got %d", len(qp.Filters))
	}

	// Check first filter
	f1 := qp.Filters[0]
	if f1.Field != "metadata" {
		t.Fatalf("expected field 'metadata', got '%s'", f1.Field)
	}
	if f1.Value != "$.environment" {
		t.Fatalf("expected value '$.environment', got '%s'", f1.Value)
	}
	if f1.FilterOperation != resources.JsonPathExpression {
		t.Fatalf("expected operation JsonPathExpression, got %v", f1.FilterOperation)
	}

	// Check second filter
	f2 := qp.Filters[1]
	if f2.Field != "metadata" {
		t.Fatalf("expected field 'metadata', got '%s'", f2.Field)
	}
	if f2.Value != "$.region" {
		t.Fatalf("expected value '$.region', got '%s'", f2.Value)
	}
	if f2.FilterOperation != resources.JsonPathExpression {
		t.Fatalf("expected operation JsonPathExpression, got %v", f2.FilterOperation)
	}
}

func TestFilterQuery_JsonPathSort(t *testing.T) {
	req := &http.Request{}
	req.URL = &url.URL{}
	q := req.URL.Query()
	q.Add("sort_by", "metadata[jsonpath]$.env")
	req.URL.RawQuery = q.Encode()

	filterFieldMap := map[string]resources.FilterFieldType{
		"metadata": resources.JsonFilterFieldType,
	}

	qp, err := corequery.FilterQuery(req, filterFieldMap)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if qp == nil {
		t.Fatalf("expected QueryParameters, got nil")
	}

	if qp.Sort.SortField != "metadata" {
		t.Errorf("expected sort field 'metadata', got '%s'", qp.Sort.SortField)
	}
	if qp.Sort.JsonPathExpr != "$.env" {
		t.Errorf("expected json path '$.env', got '%s'", qp.Sort.JsonPathExpr)
	}
}
func TestIsValidJsonPath(t *testing.T) {
	tests := []struct {
		name     string
		jsonPath string
		valid    bool
	}{
		// Valid simple paths
		{"simple property", "$.environment", true},
		{"nested property", "$.location.region", true},
		{"with numbers", "$.config123.value456", true},
		{"with underscores", "$.my_field.sub_field", true},
		{"deep nesting", "$.a.b.c.d.e.f", true},

		// Valid PostgreSQL JSONPath expressions
		{"array access", "$.tags[0]", true},
		{"array wildcard", "$.tags[*]", true},
		{"array last", "$.tags[last]", true},
		{"array filter", "$.tags[*] ? (@ == \"production\")", true},
		{"comparison", "$.version > 1", true},
		{"equality", "$.environment == \"production\"", true},
		{"logical and", "$.active == true && $.version > 1", true},
		{"logical or", "$.status == \"active\" || $.status == \"pending\"", true},
		{"exists in path", "$.config.database", true},
		{"nested array filter", "$.users[*] ? (@.role == \"admin\")", true},
		{"with hyphens", "$.field-name.sub-field", true},
		{"with spaces in filter", "$.field ? (@ == \"value with spaces\")", true},

		// Invalid paths - SQL injection attempts
		{"single quote SQL injection", "$.field'; DROP TABLE devices; --", false},
		{"double quote SQL injection", `$.field"; DROP TABLE devices; --`, false},
		{"semicolon attack", "$.field;DELETE FROM devices", false},
		{"SQL comment", "$.field-- DROP TABLE", false},
		{"union attack", "$.field' UNION SELECT * FROM users--", false},
		{"delete keyword", "$.field DELETE FROM users", false},
		{"drop keyword", "$.field DROP TABLE devices", false},
		{"insert keyword", "$.field INSERT INTO users", false},
		{"update keyword", "$.field UPDATE users SET", false},
		{"exec keyword", "$.field EXEC sp_help", false},
		{"script tag", "$.field<script>alert(1)</script>", false},
		{"backslash escape", "$.field\\escape", false},

		// Invalid structure
		{"no prefix", "environment", false},
		{"unbalanced brackets", "$.field[", false},
		{"unbalanced parens", "$.field(", false},
		{"excessive operators", "$.field===value", false},
		{"empty", "", false},
		{"too long", "$." + string(make([]byte, 500)), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := corequery.IsValidJSONPath(tt.jsonPath)
			if result != tt.valid {
				t.Errorf("corequery.IsValidJSONPath(%q) = %v, want %v", tt.jsonPath, result, tt.valid)
			}
		})
	}
}

func TestIsSimpleJsonPath(t *testing.T) {
	tests := []struct {
		name     string
		jsonPath string
		simple   bool
	}{
		// Simple paths (suitable for sorting)
		{"simple property", "$.environment", true},
		{"nested property", "$.location.region", true},
		{"with numbers", "$.config123.value456", true},
		{"with underscores", "$.my_field.sub_field", true},
		{"with hyphens", "$.field-name", true},
		{"array index", "$.tags[0]", true},
		{"array last", "$.tags[last]", true},
		{"array bracket", "$[0]", true},
		{"array other index", "$.tags[1]", true},
		{"nested after index", "$.items[0].name", true},

		// Complex paths (not suitable for sorting)
		{"array wildcard", "$.tags[*]", false},
		{"member wildcard", "$.*", false},
		{"negative index", "$.tags[-1]", false},
		{"slice", "$.tags[1:2]", false},
		{"unclosed bracket", "$.tags[", false},
		{"empty key", "$.a..b", false},
		{"trailing dot", "$.a.", false},
		{"array filter", "$.tags[*] ? (@ == \"production\")", false},
		{"comparison", "$.version > 1", false},
		{"equality", "$.environment == \"production\"", false},
		{"logical and", "$.active == true && $.version > 1", false},
		{"logical or", "$.status == \"active\" || $.status == \"pending\"", false},
		{"with quotes", "$.field ? (@ == \"value\")", false},
		{"with spaces", "$.field name", false},
		{"with at symbol", "$.field ? (@.value)", false},

		// Invalid
		{"no prefix", "environment", false},
		{"empty", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := corequery.IsSimpleJSONPath(tt.jsonPath)
			if result != tt.simple {
				t.Errorf("corequery.IsSimpleJSONPath(%q) = %v, want %v", tt.jsonPath, result, tt.simple)
			}
		})
	}
}

func TestFilterQuery_JsonPathSort_SQLInjection(t *testing.T) {
	// Test that SQL injection attempts are rejected
	maliciousInputs := []string{
		"metadata[jsonpath]$.field'; DROP TABLE devices; --",
		"metadata[jsonpath]$.field\"; DELETE FROM devices; --",
		"metadata[jsonpath]$.field' UNION SELECT * FROM users--",
		"metadata[jsonpath]$.field(); ",
	}

	filterFieldMap := map[string]resources.FilterFieldType{
		"metadata": resources.JsonFilterFieldType,
	}

	for _, input := range maliciousInputs {
		req := &http.Request{}
		req.URL = &url.URL{}
		q := req.URL.Query()
		q.Add("sort_by", input)
		req.URL.RawQuery = q.Encode()

		qp, err := corequery.FilterQuery(req, filterFieldMap)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if qp.Sort.JsonPathExpr != "" {
			t.Errorf("SQL injection attempt should be rejected: %s", input)
			t.Errorf("Got JsonPathExpr: %s", qp.Sort.JsonPathExpr)
		}
	}
}
