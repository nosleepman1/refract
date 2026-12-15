package diff

import (
	"net/http"
	"testing"

	"github.com/nosleepman1/refract/internal/tape"
)

func makeTapeExchange(seq int, method, path string, status int, durMs float64, body string) tape.Exchange {
	b, enc, sum := tape.EncodeBody([]byte(body))
	return tape.Exchange{
		Seq:        seq,
		DurationMs: durMs,
		Request: tape.RequestRecord{
			Method: method,
			Path:   path,
		},
		Response: tape.ResponseRecord{
			Status:       status,
			Headers:      map[string][]string{"Content-Type": {"application/json"}, "X-Api-Version": {"v1"}},
			Body:         b,
			BodyEncoding: enc,
			BodySHA256:   sum,
		},
	}
}

func TestCompareTapesDetectsBreakingAddedAndLatency(t *testing.T) {
	base := &tape.Tape{
		Exchanges: []tape.Exchange{
			makeTapeExchange(1, http.MethodGet, "/v1/users/42", http.StatusOK, 10, `{"id":42,"name":"Alice","currency":"USD"}`),
			makeTapeExchange(2, http.MethodDelete, "/v1/sessions/9", http.StatusNoContent, 5, ``),
		},
	}
	cand := &tape.Tape{
		Exchanges: []tape.Exchange{
			makeTapeExchange(1, http.MethodGet, "/v1/users/99", http.StatusOK, 65, `{"id":99,"name":"Bob","tier":"pro"}`),
			makeTapeExchange(2, http.MethodPost, "/v1/audit", http.StatusCreated, 8, `{"ok":true}`),
		},
	}
	cand.Exchanges[0].Response.Headers["X-Api-Version"] = []string{"v2"}

	rep, err := CompareTapes(base, cand, Options{
		CompareHeaders:        []string{"X-Api-Version"},
		LatencyRatioThreshold: 1.5,
		LatencyMinDeltaMs:     15,
	})
	if err != nil {
		t.Fatalf("CompareTapes failed: %v", err)
	}
	if rep.Summary.Passed {
		t.Fatalf("expected failed diff due to breaking changes, got %+v", rep.Summary)
	}

	foundKind := make(map[ChangeKind]bool)
	for _, f := range rep.Findings {
		foundKind[f.Kind] = true
	}
	for _, want := range []ChangeKind{
		KindFieldRemoved,
		KindFieldAdded,
		KindEndpointRemoved,
		KindEndpointAdded,
		KindHeaderChanged,
		KindLatencyRegression,
	} {
		if !foundKind[want] {
			t.Errorf("missing expected finding kind %s; findings=%+v", want, rep.Findings)
		}
	}
}

func TestCompareTapesCleanAndDifferentSampleCounts(t *testing.T) {
	base := &tape.Tape{
		Exchanges: []tape.Exchange{
			makeTapeExchange(1, http.MethodGet, "/v1/health", http.StatusOK, 4, `{"ok":true}`),
			makeTapeExchange(2, http.MethodGet, "/v1/health", http.StatusOK, 5, `{"ok":true}`),
		},
	}
	cand := &tape.Tape{
		Exchanges: []tape.Exchange{
			makeTapeExchange(1, http.MethodGet, "/v1/health", http.StatusOK, 4, `{"ok":true,"region":"us-east"}`),
		},
	}
	rep, err := CompareTapes(base, cand, Options{})
	if err != nil {
		t.Fatalf("CompareTapes failed: %v", err)
	}
	if !rep.Summary.Passed {
		t.Fatalf("additive field should not break contract: %+v", rep.Findings)
	}
	if rep.Summary.Info != 1 {
		t.Fatalf("expected 1 INFO finding, got %+v", rep.Summary)
	}
}
