package har

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/nosleepman1/refract/internal/tape"
)

type exportArchive struct {
	Log exportLog `json:"log"`
}

type exportLog struct {
	Version string  `json:"version"`
	Creator creator `json:"creator"`
	Entries []Entry `json:"entries"`
}

type creator struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// ExportFile writes t as a standard HAR 1.2 JSON file at outPath.
func ExportFile(t *tape.Tape, outPath string) error {
	dir := filepath.Dir(outPath)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create har export dir %s: %w", dir, err)
		}
	}
	f, err := os.Create(outPath)
	if err != nil {
		return fmt.Errorf("create har export %s: %w", outPath, err)
	}
	if err := Export(t, f); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// Export serializes t into HAR 1.2 JSON written to w.
func Export(t *tape.Tape, w io.Writer) error {
	if t == nil {
		return fmt.Errorf("export har: nil tape")
	}

	baseURL := strings.TrimRight(t.Header.Upstream, "/")
	if baseURL == "" {
		baseURL = "http://localhost"
	}

	entries := make([]Entry, 0, len(t.Exchanges))
	for _, ex := range t.Exchanges {
		fullURL := baseURL + ex.Request.Path
		if ex.Request.RawQuery != "" {
			fullURL += "?" + ex.Request.RawQuery
		}

		reqBytes, _ := tape.DecodeBody(ex.Request.Body, ex.Request.BodyEncoding)
		var postData *PostData
		if len(reqBytes) > 0 {
			postData = &PostData{
				MimeType: tape.FirstHeader(ex.Request.Headers, "Content-Type"),
				Text:     string(reqBytes),
			}
		}

		respBytes, _ := tape.DecodeBody(ex.Response.Body, ex.Response.BodyEncoding)
		respText := string(respBytes)
		respEnc := ""
		if ex.Response.BodyEncoding == tape.EncodingBase64 {
			respText = base64.StdEncoding.EncodeToString(respBytes)
			respEnc = "base64"
		}

		ts := ex.Timestamp
		if ts.IsZero() {
			ts = time.Now().UTC()
		}

		entries = append(entries, Entry{
			StartedDateTime: ts.UTC().Format(time.RFC3339Nano),
			Time:            ex.DurationMs,
			Request: Request{
				Method:   ex.Request.Method,
				URL:      fullURL,
				Headers:  headersToPairs(ex.Request.Headers),
				PostData: postData,
			},
			Response: Response{
				Status:  ex.Response.Status,
				Headers: headersToPairs(ex.Response.Headers),
				Content: Content{
					MimeType: tape.FirstHeader(ex.Response.Headers, "Content-Type"),
					Text:     respText,
					Encoding: respEnc,
				},
			},
		})
	}

	arch := exportArchive{
		Log: exportLog{
			Version: "1.2",
			Creator: creator{Name: "refract", Version: "1.2.1"},
			Entries: entries,
		},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(arch)
}

func headersToPairs(h map[string][]string) []NVPair {
	if len(h) == 0 {
		return nil
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var pairs []NVPair
	for _, k := range keys {
		for _, v := range h[k] {
			pairs = append(pairs, NVPair{Name: k, Value: v})
		}
	}
	return pairs
}
