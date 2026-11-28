package devicemanager

import (
	"context"
	"slices"
	"sort"
	"testing"

	"github.com/lamassuiot/lamassuiot/v4/core/pkg/models"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/resources"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/services"
)

// RFC-002 makes PostgreSQL JSONPath the filter contract, so every engine must
// return the same devices for these predicates. Run with
// LAMASSU_TEST_STORAGE_PROVIDER=oracle to check the Oracle translator.
func TestDeviceMetadataJsonPathContract(t *testing.T) {
	ctx := context.Background()
	dmgr, _, err := StartDeviceManagerServiceTestServer(t)
	if err != nil {
		t.Fatalf("could not create Device Manager test server: %s", err)
	}

	fixture := map[string]map[string]any{
		"p1": {"env": "prod", "priority": 10, "tags": []any{"a", "b"}, "nested": map[string]any{"l": map[string]any{"deep": "x"}}, "app": "svc"},
		"p2": {"env": []any{"prod", "dev"}, "priority": []any{1, 20}, "tags": "a"},
		"p3": {"env": nil, "priority": nil},
		"p4": {"env": map[string]any{"value": "prod"}, "priority": -3, "tags": []any{}, "nested": map[string]any{"l": map[string]any{"deep": "y"}}},
		"p5": {"env": "dev", "priority": 0},
		"p6": {},
		"p7": {"env": "PROD", "priority": "10"},
	}
	for id, metadata := range fixture {
		if _, err := dmgr.Service.CreateDevice(ctx, services.CreateDeviceInput{
			ID: id, DMSID: "jsonpath-dms", Icon: "x", IconColor: "#000", Metadata: metadata,
		}); err != nil {
			t.Fatalf("create device %s: %s", id, err)
		}
	}

	for _, tc := range []struct {
		expr string
		want []string
	}{
		// Lax mode unwraps arrays before comparing; objects are not comparable.
		{`$.env == "prod"`, []string{"p1", "p2"}},
		{`$.env != "prod"`, []string{"p2", "p3", "p5", "p7"}},
		{`$.priority > 5`, []string{"p1", "p2"}},
		{`$.tags == "b"`, []string{"p1"}},
		// Negation is true only when the comparison is false for every item:
		// JSON null compares false (not unknown), mismatched types stay unknown.
		{`!($.env == "prod")`, []string{"p3", "p5", "p6", "p7"}},
		{`!($.priority > 5)`, []string{"p3", "p4", "p5", "p6"}},
		{`!($.priority <= 0)`, []string{"p1", "p2", "p3", "p6"}},
		// Zero literals.
		{`$.priority < 0`, []string{"p4"}},
		{`$.priority <= 0`, []string{"p4", "p5"}},
		{`$.priority == 0`, []string{"p5"}},
		{`$.tags.size() == 0`, []string{"p4"}},
		// Anything that is not JSON null, including arrays items and objects.
		{`$.env != null`, []string{"p1", "p2", "p4", "p5", "p7"}},
		{`$.env == null`, []string{"p3"}},
		// Member wildcards.
		{`$.nested.*.deep == "y"`, []string{"p4"}},
		{`$.* == "svc"`, []string{"p1"}},
		// Negative subscripts are out of range: lax mode matches nothing.
		{`$.tags[-1] == "b"`, []string{}},
		{`$.tags[last] == "b"`, []string{"p1"}},
		// A subscript on a scalar selects the scalar itself (lax wrapping).
		{`$.priority[0] == 10`, []string{"p1"}},
		{`$.env[0] == "prod"`, []string{"p1", "p2"}},
	} {
		t.Run(tc.expr, func(t *testing.T) {
			got := []string{}
			_, err := dmgr.HttpDeviceManagerSDK.GetDevices(ctx, services.GetDevicesInput{
				ListInput: resources.ListInput[models.Device]{
					QueryParameters: &resources.QueryParameters{PageSize: 50, Filters: []resources.FilterOption{
						{Field: "dms_owner", FilterOperation: resources.StringEqual, Value: "jsonpath-dms"},
						{Field: "metadata", FilterOperation: resources.JsonPathExpression, Value: tc.expr},
					}},
					ExhaustiveRun: true,
					ApplyFunc:     func(d models.Device) { got = append(got, d.ID) },
				},
			})
			if err != nil {
				t.Fatalf("filter %s: %s", tc.expr, err)
			}
			sort.Strings(got)
			if !slices.Equal(got, tc.want) {
				t.Errorf("filter %s: got %v, want %v", tc.expr, got, tc.want)
			}
		})
	}
}
