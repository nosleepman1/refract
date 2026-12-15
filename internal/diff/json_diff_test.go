package diff

import "testing"

func TestCompareJSONClassifications(t *testing.T) {
	base := []byte(`{
		"id": "u1",
		"total": 100,
		"currency": "USD",
		"profile": {"tier": "gold"},
		"items": [{"sku": "A1", "qty": 2}],
		"ts": "2026-01-01"
	}`)
	cand := []byte(`{
		"id": "u2",
		"total": "100.00",
		"profile": {"tier": null, "badge": "pro"},
		"items": [{"sku": "A1", "qty": 2.5}],
		"ts": "2026-12-15"
	}`)

	findings, err := CompareJSON("POST /v1/checkout", base, cand, Options{
		IgnorePaths:  []string{"$.ts", "$.id"},
		StrictValues: true,
	})
	if err != nil {
		t.Fatalf("CompareJSON failed: %v", err)
	}

	kinds := make(map[ChangeKind]Finding)
	for _, f := range findings {
		kinds[f.Kind] = f
	}

	if f, ok := kinds[KindFieldRemoved]; !ok || f.Severity != SeverityBreaking || f.Path != "$.currency" {
		t.Errorf("expected BREAKING FIELD_REMOVED on $.currency, got %+v", kinds)
	}
	if f, ok := kinds[KindTypeChanged]; !ok || f.Path == "" {
		t.Errorf("expected TYPE_CHANGED finding, got %+v", kinds)
	}
	if f, ok := kinds[KindNullabilityWiden]; !ok || f.Severity != SeverityBreaking || f.Path != "$.profile.tier" {
		t.Errorf("expected BREAKING NULLABILITY_WIDENED on $.profile.tier, got %+v", kinds)
	}
	if f, ok := kinds[KindFieldAdded]; !ok || f.Severity != SeverityInfo || f.Path != "$.profile.badge" {
		t.Errorf("expected INFO FIELD_ADDED on $.profile.badge, got %+v", kinds)
	}
	for _, f := range findings {
		if f.Path == "$.ts" || f.Path == "$.id" {
			t.Errorf("ignored path %s leaked into findings: %+v", f.Path, f)
		}
	}
}

func TestCompareJSONValueDriftAndEmpty(t *testing.T) {
	f1, err := CompareJSON("GET /v1/ping", []byte(`{"status":"ok"}`), []byte(`{"status":"degraded"}`), Options{StrictValues: true})
	if err != nil || len(f1) != 1 || f1[0].Kind != KindValueDrift || f1[0].Severity != SeverityWarning {
		t.Fatalf("expected VALUE_DRIFT warning, got %+v err=%v", f1, err)
	}

	f2, err := CompareJSON("GET /v1/ping", []byte(`{"ok":true}`), nil, Options{})
	if err != nil || len(f2) != 1 || f2[0].Severity != SeverityBreaking {
		t.Fatalf("expected breaking presence mismatch, got %+v err=%v", f2, err)
	}
}
