package tape

import (
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestWriterReaderAndVerifyRoundtrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "session.tape")
	hdr := Header{
		Generator:     "refract-test",
		RedactionMode: "tokenize",
		Upstream:      "http://localhost:8080",
	}

	wr, err := CreateFile(path, hdr)
	if err != nil {
		t.Fatalf("CreateFile failed: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ex := sampleExchange(0)
			ex.DurationMs = float64((idx + 1) * 10)
			if _, err := wr.Append(ex); err != nil {
				t.Errorf("Append %d failed: %v", idx, err)
			}
		}(i)
	}
	wg.Wait()

	if wr.Count() != 6 {
		t.Fatalf("expected count 6, got %d", wr.Count())
	}
	tip := wr.TipHash()
	if err := wr.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	res, err := VerifyFile(path)
	if err != nil {
		t.Fatalf("VerifyFile failed: %v", err)
	}
	if !res.Valid {
		t.Fatalf("expected valid tape, got violations: %+v", res.Violations)
	}
	if res.TotalExchanges != 6 || res.TipHash != tip {
		t.Fatalf("unexpected audit summary: %+v (want tip=%s)", res, tip)
	}
}

func TestVerifyDetectsTampering(t *testing.T) {
	buildValidTape := func(t *testing.T) *Tape {
		t.Helper()
		path := filepath.Join(t.TempDir(), "base.tape")
		wr, err := CreateFile(path, Header{Generator: "test", RedactionMode: "off"})
		if err != nil {
			t.Fatalf("CreateFile: %v", err)
		}
		for i := 0; i < 3; i++ {
			ex := sampleExchange(0)
			ex.Timestamp = time.Date(2026, 12, 15, 19, 0, i, 0, time.UTC)
			if _, err := wr.Append(ex); err != nil {
				t.Fatalf("Append: %v", err)
			}
		}
		_ = wr.Close()
		tp, err := ReadFile(path)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		return tp
	}

	t.Run("mutated response body", func(t *testing.T) {
		tp := buildValidTape(t)
		tp.Exchanges[1].Response.Body = `{"ok":false,"id":"tampered"}`
		res := Verify(tp)
		if res.Valid {
			t.Fatal("expected tamper detection for mutated body")
		}
		if len(res.Violations) == 0 || res.Violations[0].Seq != 2 {
			t.Fatalf("expected violation at seq 2, got %+v", res.Violations)
		}
	})

	t.Run("deleted middle exchange", func(t *testing.T) {
		tp := buildValidTape(t)
		tp.Exchanges = append(tp.Exchanges[:1], tp.Exchanges[2:]...)
		res := Verify(tp)
		if res.Valid {
			t.Fatal("expected tamper detection for deleted exchange")
		}
	})

	t.Run("reordered exchanges", func(t *testing.T) {
		tp := buildValidTape(t)
		tp.Exchanges[0], tp.Exchanges[1] = tp.Exchanges[1], tp.Exchanges[0]
		res := Verify(tp)
		if res.Valid {
			t.Fatal("expected tamper detection for reordered exchanges")
		}
	})

	t.Run("bad header version and status mutation", func(t *testing.T) {
		tp := buildValidTape(t)
		tp.Header.Version = "refract/v99"
		tp.Exchanges[0].Response.Status = http.StatusInternalServerError
		res := Verify(tp)
		if res.Valid || len(res.Violations) < 2 {
			t.Fatalf("expected >= 2 violations, got %+v", res.Violations)
		}
	})
}

func TestComputeLatencyStats(t *testing.T) {
	exchanges := make([]Exchange, 0, 5)
	for _, ms := range []float64{10, 20, 30, 40, 100} {
		exchanges = append(exchanges, Exchange{DurationMs: ms})
	}
	stats := ComputeLatencyStats(exchanges)
	if stats.Count != 5 || stats.MinMs != 10 || stats.MaxMs != 100 || stats.P50Ms != 30 || stats.MeanMs != 40 {
		t.Fatalf("unexpected latency stats: %+v", stats)
	}
	if stats.P95Ms <= 80 || stats.P95Ms > 100 {
		t.Fatalf("unexpected P95: %v", stats.P95Ms)
	}
}

func TestWriteFileReadErrorsAndWriterClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rechain.tape")
	tp := &Tape{
		Header:    Header{Generator: "test", RedactionMode: "off"},
		Exchanges: []Exchange{sampleExchange(0), sampleExchange(0)},
	}
	if err := WriteFile(path, tp); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	res, err := VerifyFile(path)
	if err != nil || !res.Valid || res.TotalExchanges != 2 {
		t.Fatalf("VerifyFile after WriteFile failed: res=%+v err=%v", res, err)
	}

	if Verify(nil).Valid {
		t.Error("Verify(nil) should be invalid")
	}
	if err := WriteFile(path, nil); err == nil {
		t.Error("WriteFile(nil) should error")
	}
	if _, err := NewWriter(nil, Header{}); err == nil {
		t.Error("NewWriter(nil) should error")
	}

	wr, err := CreateFile(filepath.Join(t.TempDir(), "close.tape"), Header{})
	if err != nil {
		t.Fatalf("CreateFile: %v", err)
	}
	if err := wr.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := wr.Close(); err != nil {
		t.Fatalf("idempotent Close failed: %v", err)
	}
	if _, err := wr.Append(sampleExchange(0)); err == nil {
		t.Error("expected error appending to closed Writer")
	}

	for _, bad := range []string{
		"",
		"{bad-json",
		`{"kind":"header"}`,
		`{"kind":"exchange"}`,
		`{"kind":"unknown"}`,
	} {
		if _, err := Read(strings.NewReader(bad)); err == nil {
			t.Errorf("Read(%q) expected error", bad)
		}
	}
}
