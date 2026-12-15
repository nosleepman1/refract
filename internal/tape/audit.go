package tape

import (
	"fmt"
	"math"
	"sort"

	"github.com/nosleepman1/refract/internal/canonical"
)

// AuditViolation describes a single integrity or format error in a tape.
type AuditViolation struct {
	Seq     int    `json:"seq"`
	Field   string `json:"field"`
	Message string `json:"message"`
}

// LatencyStats summarizes observed request latencies in milliseconds.
type LatencyStats struct {
	Count  int     `json:"count"`
	MinMs  float64 `json:"min_ms"`
	P50Ms  float64 `json:"p50_ms"`
	P95Ms  float64 `json:"p95_ms"`
	P99Ms  float64 `json:"p99_ms"`
	MaxMs  float64 `json:"max_ms"`
	MeanMs float64 `json:"mean_ms"`
}

// AuditResult reports the outcome of cryptographic Merkle chain verification.
type AuditResult struct {
	Valid           bool             `json:"valid"`
	FormatVersion   string           `json:"format_version"`
	TotalExchanges  int              `json:"total_exchanges"`
	UniqueEndpoints int              `json:"unique_endpoints"`
	TipHash         string           `json:"tip_hash"`
	Violations      []AuditViolation `json:"violations,omitempty"`
	LatencySummary  LatencyStats     `json:"latency_summary"`
}

// Verify validates the tape header, monotonic sequence numbers, body SHA-256
// digests, and full Merkle hash chain integrity.
func Verify(t *Tape) AuditResult {
	if t == nil {
		return AuditResult{
			Valid: false,
			Violations: []AuditViolation{{
				Seq:     0,
				Field:   "tape",
				Message: "nil tape",
			}},
		}
	}

	res := AuditResult{
		Valid:          true,
		FormatVersion:  t.Header.Version,
		TotalExchanges: len(t.Exchanges),
		TipHash:        t.Header.GenesisHash,
		LatencySummary: ComputeLatencyStats(t.Exchanges),
	}

	if t.Header.Version != FormatVersion {
		res.Valid = false
		res.Violations = append(res.Violations, AuditViolation{
			Seq:     0,
			Field:   "header.version",
			Message: fmt.Sprintf("expected %q, got %q", FormatVersion, t.Header.Version),
		})
	}

	expectedPrev := t.Header.GenesisHash
	if expectedPrev == "" {
		expectedPrev = GenesisHash
		res.TipHash = expectedPrev
	}

	endpoints := make(map[string]struct{})
	for i, ex := range t.Exchanges {
		endpoints[ex.Request.Method+" "+ex.Request.Path] = struct{}{}
		expectedSeq := i + 1
		if ex.Seq != expectedSeq {
			res.Valid = false
			res.Violations = append(res.Violations, AuditViolation{
				Seq:     ex.Seq,
				Field:   "seq",
				Message: fmt.Sprintf("expected seq %d, got %d", expectedSeq, ex.Seq),
			})
		}

		if ex.PrevHash != expectedPrev {
			res.Valid = false
			res.Violations = append(res.Violations, AuditViolation{
				Seq:     ex.Seq,
				Field:   "prev_hash",
				Message: fmt.Sprintf("expected prev_hash %s, got %s", expectedPrev, ex.PrevHash),
			})
		}

		verifyBodyDigest(&res, ex)

		computed, err := ComputeEntryHash(ex.PrevHash, ex)
		if err != nil {
			res.Valid = false
			res.Violations = append(res.Violations, AuditViolation{
				Seq:     ex.Seq,
				Field:   "entry_hash",
				Message: err.Error(),
			})
		} else if ex.EntryHash != computed {
			res.Valid = false
			res.Violations = append(res.Violations, AuditViolation{
				Seq:     ex.Seq,
				Field:   "entry_hash",
				Message: fmt.Sprintf("tampered entry_hash: expected %s, got %s", computed, ex.EntryHash),
			})
		}

		expectedPrev = ex.EntryHash
		res.TipHash = ex.EntryHash
	}
	res.UniqueEndpoints = len(endpoints)
	return res
}

func verifyBodyDigest(res *AuditResult, ex Exchange) {
	reqRaw, err := DecodeBody(ex.Request.Body, ex.Request.BodyEncoding)
	if err != nil {
		res.Valid = false
		res.Violations = append(res.Violations, AuditViolation{
			Seq:     ex.Seq,
			Field:   "request.body",
			Message: err.Error(),
		})
	} else if ex.Request.BodySHA256 != "" && canonical.HashBytes(reqRaw) != ex.Request.BodySHA256 {
		res.Valid = false
		res.Violations = append(res.Violations, AuditViolation{
			Seq:     ex.Seq,
			Field:   "request.body_sha256",
			Message: "request body digest mismatch",
		})
	}

	respRaw, err := DecodeBody(ex.Response.Body, ex.Response.BodyEncoding)
	if err != nil {
		res.Valid = false
		res.Violations = append(res.Violations, AuditViolation{
			Seq:     ex.Seq,
			Field:   "response.body",
			Message: err.Error(),
		})
	} else if ex.Response.BodySHA256 != "" && canonical.HashBytes(respRaw) != ex.Response.BodySHA256 {
		res.Valid = false
		res.Violations = append(res.Violations, AuditViolation{
			Seq:     ex.Seq,
			Field:   "response.body_sha256",
			Message: "response body digest mismatch",
		})
	}
}

// VerifyFile reads path and runs Merkle chain verification on its contents.
func VerifyFile(path string) (AuditResult, error) {
	t, err := ReadFile(path)
	if err != nil {
		return AuditResult{}, err
	}
	return Verify(t), nil
}

// ComputeLatencyStats calculates min, p50, p95, p99, max, and mean latencies
// across exchanges.
func ComputeLatencyStats(exchanges []Exchange) LatencyStats {
	if len(exchanges) == 0 {
		return LatencyStats{}
	}
	vals := make([]float64, len(exchanges))
	var sum float64
	for i, ex := range exchanges {
		vals[i] = ex.DurationMs
		sum += ex.DurationMs
	}
	sort.Float64s(vals)
	return LatencyStats{
		Count:  len(vals),
		MinMs:  vals[0],
		P50Ms:  percentile(vals, 0.50),
		P95Ms:  percentile(vals, 0.95),
		P99Ms:  percentile(vals, 0.99),
		MaxMs:  vals[len(vals)-1],
		MeanMs: sum / float64(len(vals)),
	}
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if len(sorted) == 1 {
		return sorted[0]
	}
	idx := p * float64(len(sorted)-1)
	lo := int(math.Floor(idx))
	hi := int(math.Ceil(idx))
	if lo == hi {
		return sorted[lo]
	}
	frac := idx - float64(lo)
	return sorted[lo] + frac*(sorted[hi]-sorted[lo])
}
