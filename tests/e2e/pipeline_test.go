package e2e

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nosleepman1/refract/internal/chaos"
	"github.com/nosleepman1/refract/internal/diff"
	"github.com/nosleepman1/refract/internal/proxy"
	"github.com/nosleepman1/refract/internal/redact"
	"github.com/nosleepman1/refract/internal/replay"
	"github.com/nosleepman1/refract/internal/report"
	"github.com/nosleepman1/refract/internal/schema"
	"github.com/nosleepman1/refract/internal/shadow"
	"github.com/nosleepman1/refract/internal/tape"
	"github.com/nosleepman1/refract/internal/verify"
)

func TestFullRefractLifecycleEndToEnd(t *testing.T) {
	synthAWS := "AKIA" + "E2ETESTKEY123456"
	synthStripe := "sk" + "_live_" + strings.Repeat("e2e9", 6)
	synthAuth := "Bearer " + "eyJ" + "hbGciOiJIUzI1NiJ9." + "eyJ" + "zdWIiOiJlMmUifQ." + strings.Repeat("sig1", 4)

	v1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/users/"):
			_, _ = io.WriteString(w, `{"id":"u1","email":"e2e@example.com","aws_key":"`+synthAWS+`","tier":"pro"}`)
		case r.URL.Path == "/v1/checkout":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"order_id":"ord_9","total":250,"currency":"USD","stripe_key":"`+synthStripe+`"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer v1.Close()

	v2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/users/"):
			_, _ = io.WriteString(w, `{"id":"u1","email":"e2e@example.com","aws_key":"`+synthAWS+`","tier":"pro","badge":"vip"}`)
		case r.URL.Path == "/v1/checkout":
			w.WriteHeader(http.StatusCreated)
			// Breaking: currency removed + total changed from integer to string.
			_, _ = io.WriteString(w, `{"order_id":"ord_9","total":"250.00","stripe_key":"`+synthStripe+`"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer v2.Close()

	dir := t.TempDir()
	baseTapePath := filepath.Join(dir, "v1.tape")
	candTapePath := filepath.Join(dir, "v2.tape")

	redactor, err := redact.New(redact.Config{
		Mode:      redact.ModeTokenize,
		Salt:      []byte("e2e-deterministic-salt-32-bytes!"),
		RedactPII: true,
	})
	if err != nil {
		t.Fatalf("redact.New: %v", err)
	}

	recordTraffic := func(upstreamURL, outPath string) {
		u, _ := url.Parse(upstreamURL)
		wr, err := tape.CreateFile(outPath, tape.Header{
			Generator:       "refract-e2e",
			RedactionMode:   redactor.Mode(),
			SaltFingerprint: redactor.SaltFingerprint(),
			Upstream:        u.String(),
		})
		if err != nil {
			t.Fatalf("CreateFile %s: %v", outPath, err)
		}
		rec, err := proxy.NewRecorder(proxy.Config{Upstream: u, Writer: wr, Redactor: redactor})
		if err != nil {
			t.Fatalf("NewRecorder: %v", err)
		}
		pSrv := httptest.NewServer(rec)
		defer pSrv.Close()

		for _, call := range []struct{ method, path, body string }{
			{http.MethodGet, "/v1/users/550e8400-e29b-41d4-a716-446655440000", ""},
			{http.MethodGet, "/v1/users/660e8400-e29b-41d4-a716-446655440001", ""},
			{http.MethodPost, "/v1/checkout", `{"amount":250}`},
		} {
			var bodyReader io.Reader
			if call.body != "" {
				bodyReader = strings.NewReader(call.body)
			}
			req, _ := http.NewRequest(call.method, pSrv.URL+call.path, bodyReader)
			req.Header.Set("Authorization", synthAuth)
			if call.body != "" {
				req.Header.Set("Content-Type", "application/json")
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("request %s: %v", call.path, err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
		if err := wr.Close(); err != nil {
			t.Fatalf("wr.Close: %v", err)
		}
	}

	// 1. Record live v1 and v2 traffic.
	recordTraffic(v1.URL, baseTapePath)
	recordTraffic(v2.URL, candTapePath)

	// 2. Assert zero raw secrets on disk & preserved deterministic correlation.
	rawV1, _ := os.ReadFile(baseTapePath)
	for _, secret := range []string{synthAWS, synthStripe, synthAuth, "e2e@example.com"} {
		if strings.Contains(string(rawV1), secret) {
			t.Fatalf("raw secret %q leaked into v1.tape", secret)
		}
	}

	// 3. Cryptographic Merkle audit + tamper detection.
	auditRes, err := tape.VerifyFile(baseTapePath)
	if err != nil || !auditRes.Valid {
		t.Fatalf("Merkle audit failed: %+v err=%v", auditRes, err)
	}
	tamperedPath := filepath.Join(dir, "tampered.tape")
	_ = os.WriteFile(tamperedPath, []byte(strings.Replace(string(rawV1), "ord_9", "ord_X", 1)), 0o644)
	tamperedRes, err := tape.VerifyFile(tamperedPath)
	if err != nil || tamperedRes.Valid || len(tamperedRes.Violations) == 0 || tamperedRes.Violations[0].Seq != 3 {
		t.Fatalf("expected tamper caught at seq 3, got %+v err=%v", tamperedRes, err)
	}

	// 4. OpenAPI 3.1 synthesis.
	baseTape, _ := tape.ReadFile(baseTapePath)
	candTape, _ := tape.ReadFile(candTapePath)
	doc, err := schema.SynthesizeOpenAPI(baseTape, schema.OpenAPIOptions{Title: "E2E API", IncludeStats: true})
	if err != nil {
		t.Fatalf("SynthesizeOpenAPI: %v", err)
	}
	oaYAML, _ := schema.MarshalOpenAPIYAML(doc)
	if !strings.Contains(string(oaYAML), "/v1/users/{user_id}") {
		t.Fatalf("expected clustered user path in OpenAPI YAML:\n%s", oaYAML)
	}

	// 5. Differential contract check + SARIF/JUnit/Markdown rendering.
	rep, err := diff.CompareTapes(baseTape, candTape, diff.Options{})
	if err != nil || rep.Summary.Passed || rep.Summary.Breaking < 2 {
		t.Fatalf("expected breaking diff findings, got %+v err=%v", rep, err)
	}
	for _, fmtName := range []string{report.FormatTerminal, report.FormatJSON, report.FormatMarkdown, report.FormatJUnit, report.FormatSARIF} {
		out, err := report.RenderDiff(rep, fmtName, true)
		if err != nil || len(out) == 0 {
			t.Fatalf("RenderDiff(%s) failed: err=%v", fmtName, err)
		}
	}

	// 6. Seeded deterministic chaos replay reproducibility.
	chaosPol, _ := chaos.ProfileByName("chaos-monkey", 1337)
	replaySeq := func() []int {
		rSrv, _ := replay.NewServer(replay.ServerConfig{
			Tape:        baseTape,
			MatchOpts:   replay.MatchOptions{Mode: replay.ModeStateless},
			ChaosPolicy: chaosPol,
			SkipSleep:   true,
		})
		ts := httptest.NewServer(rSrv)
		defer ts.Close()
		var statuses []int
		for i := 0; i < 15; i++ {
			resp, _ := http.Get(ts.URL + "/v1/users/550e8400-e29b-41d4-a716-446655440000")
			statuses = append(statuses, resp.StatusCode)
			_ = resp.Body.Close()
		}
		return statuses
	}
	sA, sB := replaySeq(), replaySeq()
	for i := range sA {
		if sA[i] != sB[i] {
			t.Fatalf("chaos sequence diverged at %d: %v vs %v", i, sA, sB)
		}
	}

	// 7. Non-blocking dark-launch shadow proxy catching live divergence.
	u1, _ := url.Parse(v1.URL)
	u2, _ := url.Parse(v2.URL)
	sp, err := shadow.NewProxy(shadow.Config{Primary: u1, Candidate: u2, Workers: 2, CandidateTimeout: time.Second})
	if err != nil {
		t.Fatalf("shadow.NewProxy: %v", err)
	}
	shadowSrv := httptest.NewServer(sp)
	resp, err := http.Post(shadowSrv.URL+"/v1/checkout", "application/json", strings.NewReader(`{"amount":250}`))
	if err != nil {
		t.Fatalf("shadow POST: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(body), `"currency":"USD"`) {
		t.Fatalf("primary shadow response altered: %s", body)
	}
	_ = sp.Close()
	shadowSrv.Close()
	if sp.Metrics().Breaking < 1 || len(sp.Divergences()) < 1 {
		t.Fatalf("shadow failed to detect live v2 divergence: metrics=%+v", sp.Metrics())
	}

	// 8. Concurrent contract verification against live v1 (PASS) and v2 (FAIL).
	r1, _ := verify.NewRunner(verify.Options{Target: u1, Concurrency: 2})
	passRep, err := r1.Run(context.Background(), baseTape)
	if err != nil || !passRep.Summary.Passed {
		t.Fatalf("verify v1 against v1 tape should pass: %+v err=%v", passRep, err)
	}
	r2, _ := verify.NewRunner(verify.Options{Target: u2, Concurrency: 2})
	failRep, err := r2.Run(context.Background(), baseTape)
	if err != nil || failRep.Summary.Passed || failRep.Summary.Breaking < 2 {
		t.Fatalf("verify v2 against v1 tape should fail with breaking findings: %+v err=%v", failRep, err)
	}
	_ = json.Valid
}
