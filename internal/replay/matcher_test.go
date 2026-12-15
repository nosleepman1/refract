package replay

import (
	"net/http"
	"testing"

	"github.com/nosleepman1/refract/internal/tape"
)

func buildTestTape() *tape.Tape {
	b1, e1, s1 := tape.EncodeBody([]byte(`{"amount":100,"ts":"t1"}`))
	r1, re1, rs1 := tape.EncodeBody([]byte(`{"step":1}`))
	r2, re2, rs2 := tape.EncodeBody([]byte(`{"step":2}`))

	u1Body, u1Enc, u1Sum := tape.EncodeBody([]byte(`{"id":42,"name":"Alice"}`))

	return &tape.Tape{
		Header: tape.Header{Version: tape.FormatVersion},
		Exchanges: []tape.Exchange{
			{
				Seq: 1,
				Request: tape.RequestRecord{
					Method:       http.MethodPost,
					Path:         "/v1/checkout",
					RawQuery:     "dry=false&nonce=111",
					Body:         b1,
					BodyEncoding: e1,
					BodySHA256:   s1,
				},
				Response: tape.ResponseRecord{Status: http.StatusCreated, Body: r1, BodyEncoding: re1, BodySHA256: rs1},
			},
			{
				Seq: 2,
				Request: tape.RequestRecord{
					Method:       http.MethodPost,
					Path:         "/v1/checkout",
					RawQuery:     "dry=false&nonce=222",
					Body:         b1,
					BodyEncoding: e1,
					BodySHA256:   s1,
				},
				Response: tape.ResponseRecord{Status: http.StatusConflict, Body: r2, BodyEncoding: re2, BodySHA256: rs2},
			},
			{
				Seq: 3,
				Request: tape.RequestRecord{
					Method: http.MethodGet,
					Path:   "/v1/users/42",
				},
				Response: tape.ResponseRecord{Status: http.StatusOK, Body: u1Body, BodyEncoding: u1Enc, BodySHA256: u1Sum},
			},
		},
	}
}

func TestMatcherExactSequentialAndStructural(t *testing.T) {
	m := NewMatcher(buildTestTape(), MatchOptions{
		Mode:        ModeSequential,
		IgnorePaths: []string{"$.ts"},
		IgnoreQuery: []string{"nonce"},
		MinScore:    0.75,
	})

	// Call 1 matches seq 1 exactly despite changed ts & nonce.
	res1 := m.Match(http.MethodPost, "/v1/checkout", "nonce=999&dry=false", []byte(`{"ts":"t99","amount":100}`))
	if !res1.Matched || res1.Tier != "exact" || res1.Exchange.Seq != 1 {
		t.Fatalf("expected exact seq 1, got %+v", res1)
	}

	// Call 2 consumes seq 2 (idempotency conflict 409) in sequential mode.
	res2 := m.Match(http.MethodPost, "/v1/checkout", "dry=false", []byte(`{"amount":100,"ts":"t88"}`))
	if !res2.Matched || res2.Exchange.Seq != 2 || res2.Exchange.Response.Status != http.StatusConflict {
		t.Fatalf("expected seq 2 (409), got %+v", res2)
	}

	// Structural fuzzy match on parameterized path /v1/users/99 -> /v1/users/42.
	res3 := m.Match(http.MethodGet, "/v1/users/99", "", nil)
	if !res3.Matched || res3.Tier != "structural" || res3.Exchange.Seq != 3 {
		t.Fatalf("expected structural match on seq 3, got %+v", res3)
	}

	// Unmatched path produces structured mismatch diagnostics.
	miss := m.Match(http.MethodGet, "/v1/unknown", "", nil)
	if miss.Matched || miss.Diagnostics == nil || len(miss.Diagnostics.Reasons) == 0 {
		t.Fatalf("expected mismatch diagnostics, got %+v", miss)
	}
}
