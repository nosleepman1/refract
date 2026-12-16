// Package har imports HTTP Archive (HAR 1.2) captures into DLP-redacted,
// Merkle-chained refract/v1 traffic tapes.
package har

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/nosleepman1/refract/internal/redact"
	"github.com/nosleepman1/refract/internal/tape"
)

// Archive models the top-level HAR 1.2 JSON document.
type Archive struct {
	Log Log `json:"log"`
}

// Log contains recorded HAR entries.
type Log struct {
	Version string  `json:"version"`
	Entries []Entry `json:"entries"`
}

// Entry represents a single HTTP transaction in a HAR log.
type Entry struct {
	StartedDateTime string   `json:"startedDateTime"`
	Time            float64  `json:"time"`
	Request         Request  `json:"request"`
	Response        Response `json:"response"`
}

// Request models the HAR request object.
type Request struct {
	Method   string    `json:"method"`
	URL      string    `json:"url"`
	Headers  []NVPair  `json:"headers"`
	PostData *PostData `json:"postData,omitempty"`
}

// Response models the HAR response object.
type Response struct {
	Status  int      `json:"status"`
	Headers []NVPair `json:"headers"`
	Content Content  `json:"content"`
}

// NVPair models a HAR name/value header entry.
type NVPair struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// PostData models a HAR request body.
type PostData struct {
	MimeType string `json:"mimeType"`
	Text     string `json:"text"`
}

// Content models a HAR response body.
type Content struct {
	MimeType string `json:"mimeType"`
	Text     string `json:"text"`
	Encoding string `json:"encoding,omitempty"`
}

// ImportOptions configures HAR conversion and DLP redaction.
type ImportOptions struct {
	HostFilter string
	Redactor   *redact.Redactor
	Generator  string
}

// ImportResult reports import counts and resulting tape Merkle tip.
type ImportResult struct {
	Imported   int    `json:"imported"`
	Skipped    int    `json:"skipped"`
	Redactions int    `json:"redactions"`
	TipHash    string `json:"tip_hash"`
}

// ImportFile reads a HAR 1.2 file at harPath and writes a verified tape to outPath.
func ImportFile(harPath, outPath string, opts ImportOptions) (*ImportResult, error) {
	f, err := os.Open(harPath)
	if err != nil {
		return nil, fmt.Errorf("open har %s: %w", harPath, err)
	}
	defer func() { _ = f.Close() }()
	return Import(f, outPath, opts)
}

// Import reads HAR JSON from r, scrubs secrets via opts.Redactor, and writes a
// Merkle-chained tape to outPath.
func Import(r io.Reader, outPath string, opts ImportOptions) (*ImportResult, error) {
	var arch Archive
	if err := json.NewDecoder(r).Decode(&arch); err != nil {
		return nil, fmt.Errorf("decode har json: %w", err)
	}
	if opts.Redactor == nil {
		red, err := redact.New(redact.Config{Mode: redact.ModeTokenize})
		if err != nil {
			return nil, fmt.Errorf("init har redactor: %w", err)
		}
		opts.Redactor = red
	}
	if opts.Generator == "" {
		opts.Generator = "refract-har-import"
	}

	wr, err := tape.CreateFile(outPath, tape.Header{
		Generator:       opts.Generator,
		RedactionMode:   opts.Redactor.Mode(),
		SaltFingerprint: opts.Redactor.SaltFingerprint(),
		Metadata:        map[string]string{"source": "har-1.2", "har_version": arch.Log.Version},
	})
	if err != nil {
		return nil, err
	}

	res := &ImportResult{}
	hostFilter := strings.ToLower(strings.TrimSpace(opts.HostFilter))

	for _, entry := range arch.Log.Entries {
		u, err := url.Parse(entry.Request.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			res.Skipped++
			continue
		}
		if hostFilter != "" && !strings.Contains(strings.ToLower(u.Host), hostFilter) {
			res.Skipped++
			continue
		}

		reqHeaders := pairsToHeaders(entry.Request.Headers)
		var reqBytes []byte
		if entry.Request.PostData != nil {
			reqBytes = []byte(entry.Request.PostData.Text)
			if entry.Request.PostData.MimeType != "" && tape.FirstHeader(reqHeaders, "Content-Type") == "" {
				reqHeaders["Content-Type"] = []string{entry.Request.PostData.MimeType}
			}
		}
		reqBody, reqEnc, reqSum := tape.EncodeBody(reqBytes)

		respHeaders := pairsToHeaders(entry.Response.Headers)
		respBytes := decodeHARContent(entry.Response.Content)
		if entry.Response.Content.MimeType != "" && tape.FirstHeader(respHeaders, "Content-Type") == "" {
			respHeaders["Content-Type"] = []string{entry.Response.Content.MimeType}
		}
		respBody, respEnc, respSum := tape.EncodeBody(respBytes)

		ts := time.Now().UTC()
		if parsedTS, err := time.Parse(time.RFC3339Nano, entry.StartedDateTime); err == nil {
			ts = parsedTS.UTC()
		}

		path := u.Path
		if path == "" {
			path = "/"
		}

		ex := tape.Exchange{
			Timestamp:  ts,
			DurationMs: entry.Time,
			Request: tape.RequestRecord{
				Method:       strings.ToUpper(entry.Request.Method),
				Path:         path,
				RawQuery:     u.RawQuery,
				Headers:      reqHeaders,
				Body:         reqBody,
				BodyEncoding: reqEnc,
				BodyBytes:    len(reqBytes),
				BodySHA256:   reqSum,
			},
			Response: tape.ResponseRecord{
				Status:       entry.Response.Status,
				Headers:      respHeaders,
				Body:         respBody,
				BodyEncoding: respEnc,
				BodyBytes:    len(respBytes),
				BodySHA256:   respSum,
			},
		}

		cleanEx, n := opts.Redactor.RedactExchange(ex)
		res.Redactions += n
		if _, err := wr.Append(cleanEx); err != nil {
			_ = wr.Close()
			return nil, fmt.Errorf("append imported exchange: %w", err)
		}
		res.Imported++
	}

	res.TipHash = wr.TipHash()
	if err := wr.Close(); err != nil {
		return nil, err
	}
	return res, nil
}

func pairsToHeaders(pairs []NVPair) map[string][]string {
	out := make(map[string][]string)
	for _, p := range pairs {
		if strings.HasPrefix(p.Name, ":") || p.Name == "" {
			continue
		}
		out[p.Name] = append(out[p.Name], p.Value)
	}
	return out
}

func decodeHARContent(c Content) []byte {
	if c.Text == "" {
		return nil
	}
	if strings.EqualFold(c.Encoding, "base64") {
		if decoded, err := base64.StdEncoding.DecodeString(c.Text); err == nil {
			return decoded
		}
	}
	return []byte(c.Text)
}
