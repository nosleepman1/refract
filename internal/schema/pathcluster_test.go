package schema

import (
	"reflect"
	"testing"
)

func TestClassifySegment(t *testing.T) {
	tests := []struct {
		seg  string
		want SegmentKind
	}{
		{"users", KindStatic},
		{"42", KindInteger},
		{"550e8400-e29b-41d4-a716-446655440000", KindUUID},
		{"01ARZ3NDEKTSV4RRFFQ69G5FAV", KindULID},
		{"507f1f77bcf86cd799439011", KindHexID},
		{"2026-12-15", KindDate},
	}

	for _, tt := range tests {
		t.Run(tt.seg, func(t *testing.T) {
			if got := ClassifySegment(tt.seg); got != tt.want {
				t.Errorf("ClassifySegment(%q) = %s; want %s", tt.seg, got, tt.want)
			}
		})
	}
}

func TestPathClustererClusteringAndDisambiguation(t *testing.T) {
	c := NewPathClusterer(3)
	paths := []string{
		"/health",
		"/v1/users/42",
		"/v1/users/99",
		"/v1/orders/550e8400-e29b-41d4-a716-446655440000/items/1",
		"/v1/orders/660e8400-e29b-41d4-a716-446655440001/items/2",
		"/v1/products/alpha-shoe",
		"/v1/products/beta-jacket",
		"/v1/products/gamma-hat",
		"/v1/products/delta-bag",
		"/v1/nodes/10/nodes/20",
	}
	for _, p := range paths {
		c.Add(p)
	}

	gotTemplates := c.Templates()
	wantTemplates := []string{
		"/health",
		"/v1/nodes/{node_id}/nodes/{node_id_2}",
		"/v1/orders/{order_id}/items/{item_id}",
		"/v1/products/{product_id}",
		"/v1/users/{user_id}",
	}
	if !reflect.DeepEqual(gotTemplates, wantTemplates) {
		t.Fatalf("Templates mismatch:\n got: %v\nwant: %v", gotTemplates, wantTemplates)
	}

	tpl, params := c.Template("/v1/orders/550e8400-e29b-41d4-a716-446655440000/items/99")
	if tpl != "/v1/orders/{order_id}/items/{item_id}" {
		t.Fatalf("unexpected template: %s", tpl)
	}
	if params["order_id"] != KindUUID || params["item_id"] != KindInteger {
		t.Fatalf("unexpected param kinds: %+v", params)
	}

	rootTpl, rootParams := c.Template("/")
	if rootTpl != "/" || len(rootParams) != 0 {
		t.Fatalf("unexpected root template: %q %+v", rootTpl, rootParams)
	}
}
