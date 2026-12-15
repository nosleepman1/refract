package verify

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/nosleepman1/refract/internal/diff"
	"github.com/nosleepman1/refract/internal/tape"
)

func TestRunnerVerifyHealthyAndRegressedTargets(t *testing.T) {
	bReq, bReqEnc, bReqSum := tape.EncodeBody([]byte(`{"amount":50}`))
	bResp, bRespEnc, bRespSum := tape.EncodeBody([]byte(`{"id":"ord_1","total":50,"currency":"USD"}`))

	tp := &tape.Tape{
		Header: tape.Header{Version: tape.FormatVersion},
		Exchanges: []tape.Exchange{
			{
				Seq:        1,
				DurationMs: 5,
				Request: tape.RequestRecord{
					Method:       http.MethodPost,
					Path:         "/v1/orders",
					Headers:      map[string][]string{"Content-Type": {"application/json"}},
					Body:         bReq,
					BodyEncoding: bReqEnc,
					BodySHA256:   bReqSum,
				},
				Response: tape.ResponseRecord{
					Status:       http.StatusCreated,
					Headers:      map[string][]string{"Content-Type": {"application/json"}},
					Body:         bResp,
					BodyEncoding: bRespEnc,
					BodySHA256:   bRespSum,
				},
			},
		},
	}

	healthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Verify-Token") != "override-ok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"ord_1","total":50,"currency":"USD"}`)
	}))
	defer healthy.Close()

	hu, _ := url.Parse(healthy.URL)
	runner, err := NewRunner(Options{
		Target:       hu,
		Concurrency:  2,
		ExtraHeaders: map[string]string{"X-Verify-Token": "override-ok"},
	})
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	passRep, err := runner.Run(context.Background(), tp)
	if err != nil {
		t.Fatalf("Run healthy: %v", err)
	}
	if !passRep.Summary.Passed || passRep.Summary.TotalFindings != 0 {
		t.Fatalf("expected clean pass, got %+v", passRep)
	}

	regressed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"ord_1","total":"50"}`)
	}))
	defer regressed.Close()

	ru, _ := url.Parse(regressed.URL)
	regRunner, _ := NewRunner(Options{Target: ru, DiffOpts: diff.Options{}})
	failRep, err := regRunner.Run(context.Background(), tp)
	if err != nil {
		t.Fatalf("Run regressed: %v", err)
	}
	if failRep.Summary.Passed || failRep.Summary.Breaking < 2 {
		t.Fatalf("expected breaking failure (currency removed + total type changed), got %+v", failRep)
	}
}
