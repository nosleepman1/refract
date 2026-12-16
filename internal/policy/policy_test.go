package policy

import (
	"net/http"
	"testing"

	"github.com/nosleepman1/refract/internal/diff"
	"github.com/nosleepman1/refract/internal/tape"
)

func TestEvaluateSecurityAndSLOPolicies(t *testing.T) {
	insecureTape := &tape.Tape{
		Exchanges: []tape.Exchange{
			{
				Seq:        1,
				DurationMs: 120.0,
				Request:    tape.RequestRecord{Method: http.MethodGet, Path: "/v1/session"},
				Response: tape.ResponseRecord{
					Status: http.StatusInternalServerError,
					Headers: map[string][]string{
						"Content-Type":                     {"text/html"},
						"Access-Control-Allow-Origin":      {"*"},
						"Access-Control-Allow-Credentials": {"true"},
						"Set-Cookie":                       {"sid=abc; Path=/"},
						"X-Powered-By":                     {"Express"},
					},
				},
			},
		},
	}

	rep, err := Evaluate(insecureTape, Options{
		MaxP95Ms:     50.0,
		MaxErrorRate: 0.10,
		RequireCSP:   true,
		RequireHSTS:  true,
	})
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	if rep.Summary.Passed {
		t.Fatalf("expected insecure tape to fail policy evaluation")
	}

	found := make(map[diff.ChangeKind]bool)
	for _, f := range rep.Findings {
		found[f.Kind] = true
	}
	for _, want := range []diff.ChangeKind{
		KindMissingHSTS,
		KindMissingCSP,
		KindMissingNoSniff,
		KindUnsafeCORS,
		KindInsecureCookie,
		KindServerBannerLeak,
		KindSLOP95Exceeded,
		KindSLOErrorRateAbove,
	} {
		if !found[want] {
			t.Errorf("expected policy finding %s, got %+v", want, rep.Findings)
		}
	}

	hardened := &tape.Tape{
		Exchanges: []tape.Exchange{
			{
				Seq:        1,
				DurationMs: 8.0,
				Request:    tape.RequestRecord{Method: http.MethodGet, Path: "/v1/health"},
				Response: tape.ResponseRecord{
					Status: http.StatusOK,
					Headers: map[string][]string{
						"Content-Type":              {"application/json"},
						"Strict-Transport-Security": {"max-age=63072000; includeSubDomains"},
						"Content-Security-Policy":   {"default-src 'none'"},
						"X-Content-Type-Options":    {"nosniff"},
						"Set-Cookie":                {"sid=ok; HttpOnly; Secure; SameSite=Strict"},
					},
				},
			},
		},
	}

	cleanRep, err := Evaluate(hardened, Options{MaxP95Ms: 50, MaxErrorRate: 0.05, RequireCSP: true, RequireHSTS: true})
	if err != nil || !cleanRep.Summary.Passed || cleanRep.Summary.TotalFindings != 0 {
		t.Fatalf("expected hardened tape to pass cleanly, got %+v err=%v", cleanRep, err)
	}
}
