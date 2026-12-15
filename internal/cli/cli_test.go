package cli

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCLIRootHelpAndValidation(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := Run(context.Background(), nil, &out, &errBuf); code != ExitOK {
		t.Fatalf("expected ExitOK for empty args, got %d", code)
	}
	if !strings.Contains(out.String(), "refract") || !strings.Contains(out.String(), "Usage:") {
		t.Fatalf("unexpected root usage: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), []string{"unknown-cmd"}, &out, &errBuf); code != ExitUsage {
		t.Fatalf("expected ExitUsage for unknown command, got %d", code)
	}

	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), []string{"record"}, &out, &errBuf); code != ExitUsage {
		t.Fatalf("expected ExitUsage for record without --upstream, got %d", code)
	}

	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), []string{"shadow", "--primary", "http://localhost:1"}, &out, &errBuf); code != ExitUsage {
		t.Fatalf("expected ExitUsage for shadow without --candidate, got %d", code)
	}
}

func TestCLIRecordReplayShadowLifecycle(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer up.Close()

	tapePath := filepath.Join(t.TempDir(), "cli.tape")

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	var out, errBuf bytes.Buffer
	code := Run(ctx, []string{"record", "--upstream", up.URL, "--out", tapePath, "--listen", "127.0.0.1:0"}, &out, &errBuf)
	if code != ExitOK {
		t.Fatalf("record failed: code=%d stderr=%s", code, errBuf.String())
	}

	ctx2, cancel2 := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel2()
	out.Reset()
	errBuf.Reset()
	code = Run(ctx2, []string{"replay", "--listen", "127.0.0.1:0", tapePath}, &out, &errBuf)
	if code != ExitOK {
		t.Fatalf("replay failed: code=%d stderr=%s", code, errBuf.String())
	}

	ctx3, cancel3 := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel3()
	out.Reset()
	errBuf.Reset()
	code = Run(ctx3, []string{"shadow", "--primary", up.URL, "--candidate", up.URL, "--listen", "127.0.0.1:0"}, &out, &errBuf)
	if code != ExitOK {
		t.Fatalf("shadow failed: code=%d stderr=%s", code, errBuf.String())
	}
}
