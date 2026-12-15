package chaos

import (
	"bytes"
	"net/http"
	"testing"
)

func TestEngineSeededDeterminism(t *testing.T) {
	p1, err := ProfileByName("chaos-monkey", 4242)
	if err != nil {
		t.Fatalf("ProfileByName failed: %v", err)
	}
	p2, _ := ProfileByName("chaos-monkey", 4242)
	p3, _ := ProfileByName("chaos-monkey", 9999)

	e1 := NewEngine(p1)
	e2 := NewEngine(p2)
	e3 := NewEngine(p3)

	diverged := false
	for i := 0; i < 40; i++ {
		d1 := e1.Evaluate(http.MethodGet, "/v1/orders")
		d2 := e2.Evaluate(http.MethodGet, "/v1/orders")
		d3 := e3.Evaluate(http.MethodGet, "/v1/orders")

		if d1.Step != d2.Step || d1.Delay != d2.Delay || d1.InjectStatus != d2.InjectStatus ||
			d1.TruncateRatio != d2.TruncateRatio || d1.Reason != d2.Reason ||
			!bytes.Equal(d1.InjectBody, d2.InjectBody) {
			t.Fatalf("step %d mismatch for identical seed: %+v vs %+v", i, d1, d2)
		}
		if d1.InjectStatus != d3.InjectStatus || d1.Delay != d3.Delay {
			diverged = true
		}
	}
	if !diverged {
		t.Fatal("expected distinct chaos trajectories for different seeds")
	}
}

func TestRouteScopingAndProfiles(t *testing.T) {
	if len(ListProfiles()) < 4 {
		t.Fatalf("expected built-in profiles")
	}
	if _, err := ProfileByName("does-not-exist", 1); err == nil {
		t.Fatal("expected error for unknown profile")
	}

	none, err := ProfileByName("none", 10)
	if err != nil || none.Enabled {
		t.Fatalf("expected disabled none profile, got %+v err=%v", none, err)
	}
	if d := NewEngine(none).Evaluate(http.MethodGet, "/v1/ping"); d.Applied {
		t.Fatalf("disabled engine should not apply chaos")
	}

	for _, name := range []string{"flaky-edge", "degraded-db", "rate-limited"} {
		p, err := ProfileByName(name, 7)
		if err != nil || !p.Enabled {
			t.Fatalf("profile %s failed: %+v err=%v", name, p, err)
		}
	}

	scoped := NewEngine(Policy{
		Enabled:       true,
		Seed:          11,
		ErrorRate:     1.0,
		ErrorStatuses: []int{503},
		Routes:        []string{"POST /v1/checkout/*"},
	})
	if d := scoped.Evaluate(http.MethodGet, "/v1/checkout/1"); d.Applied {
		t.Errorf("GET should not match POST-scoped chaos route")
	}
	if d := scoped.Evaluate(http.MethodPost, "/v1/checkout/1"); !d.Applied || d.InjectStatus != 503 {
		t.Errorf("POST should trigger scoped 503 fault, got %+v", d)
	}
}

func TestApplyTruncation(t *testing.T) {
	in := []byte(`{"hello":"world","count":123}`)
	out := ApplyTruncation(in, 0.5)
	if len(out) >= len(in) || len(out) == 0 {
		t.Fatalf("expected partial truncation, got len=%d (orig=%d)", len(out), len(in))
	}
	if got := ApplyTruncation(in, 0); !bytes.Equal(got, in) {
		t.Errorf("ratio 0 should return unmodified slice")
	}
}
