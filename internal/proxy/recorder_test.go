package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nosleepman1/refract/internal/redact"
	"github.com/nosleepman1/refract/internal/tape"
)

func TestRecorderCapturesRedactsAndChainsTraffic(t *testing.T) {
	syntheticSecret := "sk" + "_live_" + strings.Repeat("9z8y", 6)

	var seenAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"ok":true,"token":"`+syntheticSecret+`"}`)
	}))
	defer upstream.Close()

	u, _ := url.Parse(upstream.URL)
	tapePath := filepath.Join(t.TempDir(), "captured.tape")
	redactor, err := redact.New(redact.Config{
		Mode: redact.ModeTokenize,
		Salt: []byte("proxy-test-salt-32-bytes-long-00"),
	})
	if err != nil {
		t.Fatalf("redact.New: %v", err)
	}

	wr, err := tape.CreateFile(tapePath, tape.Header{
		Generator:       "refract-test",
		RedactionMode:   redactor.Mode(),
		SaltFingerprint: redactor.SaltFingerprint(),
		Upstream:        u.String(),
	})
	if err != nil {
		t.Fatalf("CreateFile: %v", err)
	}

	var callbackSeq int
	rec, err := NewRecorder(Config{
		Upstream:      u,
		Writer:        wr,
		Redactor:      redactor,
		MaxBodyBytes:  1024,
		InjectHeaders: true,
		OnExchange: func(ex tape.Exchange) {
			callbackSeq = ex.Seq
		},
	})
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}

	proxySrv := httptest.NewServer(rec)
	defer proxySrv.Close()

	req, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/v1/payments?api_key=rawkey", strings.NewReader(`{"secret":"`+syntheticSecret+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer upstream-real-token")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("client Do: %v", err)
	}
	respBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %d", resp.StatusCode)
	}
	if seenAuth != "Bearer upstream-real-token" {
		t.Fatalf("upstream did not receive unredacted Authorization header: %q", seenAuth)
	}
	if !strings.Contains(string(respBody), syntheticSecret) {
		t.Fatalf("client response should preserve upstream response body")
	}
	if resp.Header.Get("X-Refract-Seq") != "1" || callbackSeq != 1 {
		t.Fatalf("expected seq 1 header & callback, got header=%q cb=%d", resp.Header.Get("X-Refract-Seq"), callbackSeq)
	}

	if err := wr.Close(); err != nil {
		t.Fatalf("wr.Close: %v", err)
	}

	rawTape, err := os.ReadFile(tapePath)
	if err != nil {
		t.Fatalf("ReadFile raw: %v", err)
	}
	for _, secret := range []string{"upstream-real-token", syntheticSecret, "rawkey"} {
		if strings.Contains(string(rawTape), secret) {
			t.Errorf("raw secret %q leaked into tape file!", secret)
		}
	}

	auditRes, err := tape.VerifyFile(tapePath)
	if err != nil || !auditRes.Valid {
		t.Fatalf("Merkle audit failed: res=%+v err=%v", auditRes, err)
	}
	if rec.Stats().TotalRequests != 1 || rec.Stats().RedactionsApplied < 3 {
		t.Fatalf("unexpected recorder stats: %+v", rec.Stats())
	}
}

func TestRecorderTruncationErrorsAndBadGateway(t *testing.T) {
	if _, err := NewRecorder(Config{}); err == nil {
		t.Fatal("expected error for nil upstream")
	}
	u, _ := url.Parse("http://127.0.0.1:1")
	if _, err := NewRecorder(Config{Upstream: u}); err == nil {
		t.Fatal("expected error for nil writer")
	}

	largePayload := strings.Repeat("A", 500)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, largePayload)
	}))
	defer upstream.Close()

	upURL, _ := url.Parse(upstream.URL)
	tapePath := filepath.Join(t.TempDir(), "trunc.tape")
	wr, err := tape.CreateFile(tapePath, tape.Header{Generator: "test", RedactionMode: "off"})
	if err != nil {
		t.Fatalf("CreateFile: %v", err)
	}
	rec, err := NewRecorder(Config{Upstream: upURL, Writer: wr, MaxBodyBytes: 64})
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	pSrv := httptest.NewServer(rec)
	defer pSrv.Close()

	resp, err := http.Post(pSrv.URL+"/big", "text/plain", strings.NewReader(largePayload))
	if err != nil {
		t.Fatalf("POST big: %v", err)
	}
	_ = resp.Body.Close()
	_ = wr.Close()

	tp, err := tape.ReadFile(tapePath)
	if err != nil || len(tp.Exchanges) != 1 || !tp.Exchanges[0].Meta.Truncated {
		t.Fatalf("expected Truncated=true exchange, got %+v err=%v", tp, err)
	}

	// Bad gateway when upstream is unreachable.
	closedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedURL, _ := url.Parse(closedSrv.URL)
	closedSrv.Close()

	wr2, _ := tape.CreateFile(filepath.Join(t.TempDir(), "bg.tape"), tape.Header{Generator: "test", RedactionMode: "off"})
	rec2, _ := NewRecorder(Config{Upstream: closedURL, Writer: wr2})
	bgSrv := httptest.NewServer(rec2)
	defer bgSrv.Close()
	bgResp, err := http.Get(bgSrv.URL + "/down")
	if err != nil {
		t.Fatalf("GET down: %v", err)
	}
	_ = bgResp.Body.Close()
	_ = wr2.Close()
	if bgResp.StatusCode != http.StatusBadGateway || rec2.Stats().Errors == 0 {
		t.Fatalf("expected 502 and error count > 0, got status=%d stats=%+v", bgResp.StatusCode, rec2.Stats())
	}
}

func TestRecorderCapturesAndRedactsSSEChunks(t *testing.T) {
	synthSecret := "sk" + "_live_" + strings.Repeat("s5e1", 6)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, "data: {\"token\":\""+synthSecret+"\"}\n\n")
		if flusher != nil {
			flusher.Flush()
		}
		time.Sleep(5 * time.Millisecond)
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
		if flusher != nil {
			flusher.Flush()
		}
	}))
	defer upstream.Close()

	upURL, _ := url.Parse(upstream.URL)
	tapePath := filepath.Join(t.TempDir(), "sse.tape")
	red, _ := redact.New(redact.Config{Mode: redact.ModeTokenize, Salt: []byte("sse-proxy-salt-32-bytes-long-000")})
	wr, err := tape.CreateFile(tapePath, tape.Header{Generator: "test", RedactionMode: red.Mode()})
	if err != nil {
		t.Fatalf("CreateFile: %v", err)
	}
	rec, err := NewRecorder(Config{Upstream: upURL, Writer: wr, Redactor: red})
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	pSrv := httptest.NewServer(rec)
	defer pSrv.Close()

	resp, err := http.Get(pSrv.URL + "/v1/chat/completions")
	if err != nil {
		t.Fatalf("GET sse: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = wr.Close()

	raw, _ := os.ReadFile(tapePath)
	if strings.Contains(string(raw), synthSecret) {
		t.Fatal("SSE secret leaked into tape")
	}
	tp, err := tape.ReadFile(tapePath)
	if err != nil || len(tp.Exchanges) != 1 || len(tp.Exchanges[0].Response.StreamChunks) != 2 {
		t.Fatalf("expected 2 captured SSE StreamChunks, got %+v err=%v", tp, err)
	}
	if audit := tape.Verify(tp); !audit.Valid {
		t.Fatalf("SSE tape failed Merkle audit: %+v", audit)
	}
}
