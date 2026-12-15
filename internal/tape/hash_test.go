package tape

import (
	"bytes"
	"net/http"
	"testing"
	"time"
)

func sampleExchange(seq int) Exchange {
	reqBody, reqEnc, reqSum := EncodeBody([]byte(`{"amount":42,"currency":"USD"}`))
	respBody, respEnc, respSum := EncodeBody([]byte(`{"ok":true,"id":"ord_1"}`))
	return Exchange{
		Seq:        seq,
		Timestamp:  time.Date(2026, 12, 15, 19, 0, 0, 0, time.UTC),
		DurationMs: 12.5,
		Request: RequestRecord{
			Method:       http.MethodPost,
			Path:         "/v1/orders",
			RawQuery:     "dry_run=false",
			Headers:      map[string][]string{"Content-Type": {"application/json"}},
			Body:         reqBody,
			BodyEncoding: reqEnc,
			BodyBytes:    len(`{"amount":42,"currency":"USD"}`),
			BodySHA256:   reqSum,
		},
		Response: ResponseRecord{
			Status:       http.StatusCreated,
			Headers:      map[string][]string{"Content-Type": {"application/json"}},
			Body:         respBody,
			BodyEncoding: respEnc,
			BodyBytes:    len(`{"ok":true,"id":"ord_1"}`),
			BodySHA256:   respSum,
		},
	}
}

func TestComputeEntryHashDeterminismAndSensitivity(t *testing.T) {
	ex := sampleExchange(1)
	h1, err := ComputeEntryHash(GenesisHash, ex)
	if err != nil {
		t.Fatalf("ComputeEntryHash failed: %v", err)
	}
	h2, err := ComputeEntryHash(GenesisHash, ex)
	if err != nil {
		t.Fatalf("ComputeEntryHash second call failed: %v", err)
	}
	if h1 != h2 {
		t.Fatalf("hash not deterministic: %s != %s", h1, h2)
	}
	if id := ComputeExchangeID(h1); len(id) != 15 {
		t.Fatalf("unexpected exchange ID format: %q", id)
	}

	// Mutating any single field must change the entry hash.
	mutStatus := ex
	mutStatus.Response.Status = http.StatusOK
	hStatus, _ := ComputeEntryHash(GenesisHash, mutStatus)
	if hStatus == h1 {
		t.Errorf("status mutation did not alter entry hash")
	}

	mutBody := ex
	mutBody.Response.Body = `{"ok":false,"id":"ord_1"}`
	hBody, _ := ComputeEntryHash(GenesisHash, mutBody)
	if hBody == h1 {
		t.Errorf("body mutation did not alter entry hash")
	}

	hPrev, _ := ComputeEntryHash("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ex)
	if hPrev == h1 {
		t.Errorf("prevHash mutation did not alter entry hash")
	}
}

func TestEncodeDecodeBinaryAndUTF8Body(t *testing.T) {
	utf8Raw := []byte("hello world")
	encStr, encType, _ := EncodeBody(utf8Raw)
	if encType != EncodingUTF8 {
		t.Fatalf("expected utf8 encoding, got %s", encType)
	}
	dec, err := DecodeBody(encStr, encType)
	if err != nil || !bytes.Equal(dec, utf8Raw) {
		t.Fatalf("utf8 roundtrip failed: got=%q err=%v", dec, err)
	}

	binRaw := []byte{0xff, 0xfe, 0x00, 0x80, 0x81}
	binStr, binType, _ := EncodeBody(binRaw)
	if binType != EncodingBase64 {
		t.Fatalf("expected base64 encoding, got %s", binType)
	}
	decBin, err := DecodeBody(binStr, binType)
	if err != nil || !bytes.Equal(decBin, binRaw) {
		t.Fatalf("binary roundtrip failed: got=%v err=%v", decBin, err)
	}
}

func TestCloneAndFirstHeader(t *testing.T) {
	h := http.Header{
		"X-Request-Id": {"req-1"},
		"Content-Type": {"application/json"},
	}
	cloned := CloneHeaders(h)
	h.Set("X-Request-Id", "mutated")
	if got := FirstHeader(cloned, "x-request-id"); got != "req-1" {
		t.Fatalf("cloned header mutated or lookup failed: got %q", got)
	}
	if got := FirstHeader(cloned, "Missing"); got != "" {
		t.Fatalf("expected empty string for missing header, got %q", got)
	}
}
