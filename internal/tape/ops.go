package tape

import (
	"fmt"
	"sort"
	"strings"
)

// FilterOptions defines selection predicates for slicing a tape.
type FilterOptions struct {
	Methods    []string
	PathPrefix string
	StatusMin  int
	StatusMax  int
	SeqMin     int
	SeqMax     int
}

// Filter returns a new Tape containing only exchanges matching opts.
// Sequence numbers and Merkle hashes are cleanly recomputed on WriteFile.
func Filter(t *Tape, opts FilterOptions) *Tape {
	if t == nil {
		return nil
	}
	methodSet := make(map[string]struct{}, len(opts.Methods))
	for _, m := range opts.Methods {
		if upper := strings.ToUpper(strings.TrimSpace(m)); upper != "" {
			methodSet[upper] = struct{}{}
		}
	}

	out := &Tape{
		Header: t.Header,
	}
	for _, ex := range t.Exchanges {
		if len(methodSet) > 0 {
			if _, ok := methodSet[strings.ToUpper(ex.Request.Method)]; !ok {
				continue
			}
		}
		if opts.PathPrefix != "" && !strings.HasPrefix(ex.Request.Path, opts.PathPrefix) {
			continue
		}
		if opts.StatusMin > 0 && ex.Response.Status < opts.StatusMin {
			continue
		}
		if opts.StatusMax > 0 && ex.Response.Status > opts.StatusMax {
			continue
		}
		if opts.SeqMin > 0 && ex.Seq < opts.SeqMin {
			continue
		}
		if opts.SeqMax > 0 && ex.Seq > opts.SeqMax {
			continue
		}
		out.Exchanges = append(out.Exchanges, ex)
	}
	return out
}

// Merge combines exchanges from multiple tapes into a single new Tape. When
// sortByTimestamp is true, exchanges are stably ordered chronologically.
func Merge(tapes []*Tape, sortByTimestamp bool) (*Tape, error) {
	if len(tapes) == 0 {
		return nil, fmt.Errorf("merge tapes: at least one tape is required")
	}

	var firstHeader Header
	hasHeader := false
	var combined []Exchange

	for _, t := range tapes {
		if t == nil {
			continue
		}
		if !hasHeader {
			firstHeader = t.Header
			hasHeader = true
		}
		combined = append(combined, t.Exchanges...)
	}
	if !hasHeader {
		return nil, fmt.Errorf("merge tapes: all inputs are nil")
	}

	if sortByTimestamp {
		sort.SliceStable(combined, func(i, j int) bool {
			return combined[i].Timestamp.Before(combined[j].Timestamp)
		})
	}

	return &Tape{
		Header:    firstHeader,
		Exchanges: combined,
	}, nil
}
