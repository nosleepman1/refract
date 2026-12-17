package har

import (
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/nosleepman1/refract/internal/redact"
	"github.com/nosleepman1/refract/internal/tape"
)

func TestExportAndReimportHARRoundtrip(t *testing.T) {
	reqB, reqEnc, reqSum := tape.EncodeBody([]byte(`{"item":"book","qty":2}`))
	respB, respEnc, respSum := tape.EncodeBody([]byte(`{"order_id":"ord_99","ok":true}`))

	tp := &tape.Tape{
		Header: tape.Header{
			Version:  tape.FormatVersion,
			Upstream: "https://shop.example.com",
		},
		Exchanges: []tape.Exchange{
			{
				Seq:        1,
				Timestamp:  time.Date(2026, 12, 17, 3, 0, 0, 0, time.UTC),
				DurationMs: 14.2,
				Request: tape.RequestRecord{
					Method:       http.MethodPost,
					Path:         "/v1/cart",
					RawQuery:     "currency=USD",
					Headers:      map[string][]string{"Content-Type": {"application/json"}},
					Body:         reqB,
					BodyEncoding: reqEnc,
					BodySHA256:   reqSum,
				},
				Response: tape.ResponseRecord{
					Status:       http.StatusCreated,
					Headers:      map[string][]string{"Content-Type": {"application/json"}},
					Body:         respB,
					BodyEncoding: respEnc,
					BodySHA256:   respSum,
				},
			},
		},
	}

	dir := t.TempDir()
	harOut := filepath.Join(dir, "roundtrip.har")
	if err := ExportFile(tp, harOut); err != nil {
		t.Fatalf("ExportFile: %v", err)
	}

	reimportedTape := filepath.Join(dir, "reimported.tape")
	red, _ := redact.New(redact.Config{Mode: redact.ModeOff})
	res, err := ImportFile(harOut, reimportedTape, ImportOptions{Redactor: red})
	if err != nil || res.Imported != 1 {
		t.Fatalf("ImportFile roundtrip failed: res=%+v err=%v", res, err)
	}

	got, err := tape.ReadFile(reimportedTape)
	if err != nil || len(got.Exchanges) != 1 {
		t.Fatalf("ReadFile roundtrip failed: err=%v", err)
	}
	ex := got.Exchanges[0]
	if ex.Request.Method != http.MethodPost || ex.Request.Path != "/v1/cart" || ex.Request.RawQuery != "currency=USD" || ex.Response.Status != http.StatusCreated {
		t.Fatalf("roundtrip mismatch: %+v", ex)
	}
	if err := ExportFile(nil, filepath.Join(dir, "nil.har")); err == nil {
		t.Error("expected error exporting nil tape")
	}
}
