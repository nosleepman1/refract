package tape

import (
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

func TestFilterAndMergeTapes(t *testing.T) {
	ex1 := sampleExchange(1)
	ex1.Request.Method = http.MethodGet
	ex1.Request.Path = "/v1/users/1"
	ex1.Response.Status = http.StatusOK
	ex1.Timestamp = time.Date(2026, 12, 17, 1, 0, 2, 0, time.UTC)

	ex2 := sampleExchange(2)
	ex2.Request.Method = http.MethodPost
	ex2.Request.Path = "/v1/orders"
	ex2.Response.Status = http.StatusCreated
	ex2.Timestamp = time.Date(2026, 12, 17, 1, 0, 1, 0, time.UTC)

	ex3 := sampleExchange(3)
	ex3.Request.Method = http.MethodGet
	ex3.Request.Path = "/health"
	ex3.Response.Status = http.StatusInternalServerError
	ex3.Timestamp = time.Date(2026, 12, 17, 1, 0, 3, 0, time.UTC)

	t1 := &Tape{
		Header:    Header{Version: FormatVersion, Generator: "test"},
		Exchanges: []Exchange{ex1, ex2, ex3},
	}

	filtered := Filter(t1, FilterOptions{
		Methods:    []string{"get"},
		PathPrefix: "/v1",
		StatusMin:  200,
		StatusMax:  299,
	})
	if len(filtered.Exchanges) != 1 || filtered.Exchanges[0].Request.Path != "/v1/users/1" {
		t.Fatalf("unexpected filtered result: %+v", filtered.Exchanges)
	}

	t2 := &Tape{
		Header:    Header{Version: FormatVersion, Generator: "test2"},
		Exchanges: []Exchange{ex2},
	}
	merged, err := Merge([]*Tape{t1, t2}, true)
	if err != nil {
		t.Fatalf("Merge failed: %v", err)
	}
	if len(merged.Exchanges) != 4 {
		t.Fatalf("expected 4 merged exchanges, got %d", len(merged.Exchanges))
	}
	if !merged.Exchanges[0].Timestamp.Equal(ex2.Timestamp) {
		t.Fatalf("expected chronological sort to place ex2 first, got %v", merged.Exchanges[0].Timestamp)
	}

	outPath := filepath.Join(t.TempDir(), "merged.tape")
	if err := WriteFile(outPath, merged); err != nil {
		t.Fatalf("WriteFile merged: %v", err)
	}
	res, err := VerifyFile(outPath)
	if err != nil || !res.Valid || res.TotalExchanges != 4 {
		t.Fatalf("merged tape Merkle verification failed: res=%+v err=%v", res, err)
	}

	if _, err := Merge(nil, false); err == nil {
		t.Error("expected error merging empty slice")
	}
}
