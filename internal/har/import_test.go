package har

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nosleepman1/refract/internal/redact"
	"github.com/nosleepman1/refract/internal/tape"
)

func TestImportHARWithHostFilterAndRedaction(t *testing.T) {
	synthSecret := "sk" + "_live_" + strings.Repeat("har9", 6)
	b64Body := base64.StdEncoding.EncodeToString([]byte(`{"status":"ok","secret":"` + synthSecret + `"}`))

	harJSON := `{
		"log": {
			"version": "1.2",
			"entries": [
				{
					"startedDateTime": "2026-12-16T03:00:00Z",
					"time": 18.4,
					"request": {
						"method": "POST",
						"url": "https://api.example.com/v1/orders?token=rawtok",
						"headers": [
							{"name": ":authority", "value": "api.example.com"},
							{"name": "Authorization", "value": "Bearer supersecret"}
						],
						"postData": {"mimeType": "application/json", "text": "{\"amount\":42}"}
					},
					"response": {
						"status": 201,
						"headers": [{"name": "Content-Type", "value": "application/json"}],
						"content": {"mimeType": "application/json", "text": "` + b64Body + `", "encoding": "base64"}
					}
				},
				{
					"startedDateTime": "2026-12-16T03:00:01Z",
					"time": 5.0,
					"request": {"method": "GET", "url": "https://cdn.thirdparty.io/pixel.png"},
					"response": {"status": 200, "content": {"mimeType": "image/png", "text": ""}}
				},
				{
					"startedDateTime": "2026-12-16T03:00:02Z",
					"time": 1.0,
					"request": {"method": "GET", "url": "data:text/plain;base64,SGVsbG8="},
					"response": {"status": 200, "content": {"text": "Hello"}}
				}
			]
		}
	}`

	dir := t.TempDir()
	harPath := filepath.Join(dir, "capture.har")
	outTape := filepath.Join(dir, "imported.tape")
	if err := os.WriteFile(harPath, []byte(harJSON), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	red, _ := redact.New(redact.Config{Mode: redact.ModeTokenize, Salt: []byte("har-salt-32-bytes-long-000000000")})
	res, err := ImportFile(harPath, outTape, ImportOptions{
		HostFilter: "api.example.com",
		Redactor:   red,
	})
	if err != nil {
		t.Fatalf("ImportFile failed: %v", err)
	}
	if res.Imported != 1 || res.Skipped != 2 || res.Redactions < 3 {
		t.Fatalf("unexpected import result: %+v", res)
	}

	rawTape, _ := os.ReadFile(outTape)
	for _, secret := range []string{"supersecret", synthSecret, "rawtok"} {
		if strings.Contains(string(rawTape), secret) {
			t.Fatalf("secret %q leaked into imported tape!", secret)
		}
	}

	audit, err := tape.VerifyFile(outTape)
	if err != nil || !audit.Valid {
		t.Fatalf("Merkle audit failed on imported tape: %+v err=%v", audit, err)
	}
}

func TestImportInvalidHAR(t *testing.T) {
	if _, err := Import(strings.NewReader("{bad"), filepath.Join(t.TempDir(), "x.tape"), ImportOptions{}); err == nil {
		t.Fatal("expected error for invalid HAR JSON")
	}
}
