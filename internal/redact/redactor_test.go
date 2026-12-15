package redact

import (
	"net/http"
	"strings"
	"testing"

	"github.com/nosleepman1/refract/internal/tape"
)

func syntheticAWSKey() string {
	return "AKIA" + "TESTKEY123456789"
}

func syntheticStripeTestKey() string {
	return "sk" + "_test_" + strings.Repeat("9a8b", 6)
}

func syntheticStripeLiveKey() string {
	return "sk" + "_live_" + strings.Repeat("7c6d", 6)
}

func syntheticGitHubToken() string {
	return "gh" + "p_" + strings.Repeat("a1b2c3", 4)
}

func syntheticJWT() string {
	return "eyJ" + "hbGciOiJIUzI1NiJ9." + "eyJ" + "zdWIiOiJ1c2VyXzEyMyJ9." + "sig" + strings.Repeat("xyz9", 4)
}

func TestRedactorDeterministicTokenizationAndModes(t *testing.T) {
	salt := []byte("super-secret-session-salt-32byte")
	r1, err := New(Config{Mode: ModeTokenize, Salt: salt, RedactPII: true})
	if err != nil {
		t.Fatalf("New r1 failed: %v", err)
	}
	r2, err := New(Config{Mode: ModeTokenize, Salt: []byte("different-salt-32-bytes-long-abc"), RedactPII: true})
	if err != nil {
		t.Fatalf("New r2 failed: %v", err)
	}

	if r1.SaltFingerprint() == "" || r1.SaltFingerprint() == r2.SaltFingerprint() {
		t.Fatalf("expected distinct non-empty salt fingerprints")
	}

	aws := syntheticAWSKey()
	stripe := syntheticStripeTestKey()
	gh := syntheticGitHubToken()
	jwt := syntheticJWT()

	tokA1 := r1.Tokenize("aws", aws)
	tokA2 := r1.Tokenize("aws", aws)
	tokB := r2.Tokenize("aws", aws)
	if tokA1 != tokA2 {
		t.Fatalf("expected deterministic token for same salt: %s != %s", tokA1, tokA2)
	}
	if tokA1 == tokB {
		t.Fatalf("expected different token for different salt")
	}

	body := []byte(`{"aws":"` + aws + `","stripe":"` + stripe + `","gh":"` + gh + `","jwt":"` + jwt + `","email":"alice@example.com","password":"my-password-123","url":"https://api.example.com/v1/users/1234567890"}`)
	clean, count := r1.RedactBody(body, "application/json")
	if count < 6 {
		t.Fatalf("expected >= 6 redactions, got %d; body=%s", count, clean)
	}
	for _, secret := range []string{aws, stripe, gh, jwt, "alice@example.com", "my-password-123"} {
		if strings.Contains(string(clean), secret) {
			t.Errorf("secret %q leaked into redacted body: %s", secret, clean)
		}
	}
	if !strings.Contains(string(clean), "https://api.example.com/v1/users/1234567890") {
		t.Errorf("non-secret URL was unexpectedly redacted: %s", clean)
	}

	maskR, _ := New(Config{Mode: ModeMask})
	masked, _ := maskR.RedactBody([]byte(`{"token":"secret-xyz"}`), "application/json")
	if !strings.Contains(string(masked), "[REDACTED:key]") {
		t.Errorf("expected mask marker, got %s", masked)
	}

	offR, _ := New(Config{Mode: ModeOff})
	untouched, offCount := offR.RedactBody(body, "application/json")
	if offCount != 0 || string(untouched) != string(body) {
		t.Errorf("ModeOff should not modify body")
	}
}

func TestLuhnValidationAvoidsFalsePositives(t *testing.T) {
	r, _ := New(Config{Mode: ModeMask, Salt: []byte("salt")})
	validPAN := "4111" + strings.Repeat("1111", 3)
	invalidPAN := "4111" + strings.Repeat("1111", 2) + "1112"
	in := []byte("valid=" + validPAN + " invalid=" + invalidPAN)
	out, count := r.RedactBody(in, "text/plain")
	if count != 1 {
		t.Fatalf("expected exactly 1 Luhn card redaction, got %d (%s)", count, out)
	}
	if !strings.Contains(string(out), "[REDACTED:card]") || !strings.Contains(string(out), invalidPAN) {
		t.Errorf("unexpected Luhn output: %s", out)
	}
}

func TestRedactExchangeImmutabilityAndCorrelation(t *testing.T) {
	r, _ := New(Config{
		Mode:         ModeTokenize,
		Salt:         []byte("fixed-salt"),
		ExtraHeaders: []string{"X-Custom-Secret"},
		ExtraKeys:    []string{"ssn"},
	})

	liveKey := syntheticStripeLiveKey()
	reqBody, reqEnc, reqSum := tape.EncodeBody([]byte(`{"api_token":"` + liveKey + `","ssn":"123-45-6789"}`))
	respBody, respEnc, respSum := tape.EncodeBody([]byte(`{"echo_token":"` + liveKey + `"}`))
	orig := tape.Exchange{
		Seq: 1,
		Request: tape.RequestRecord{
			Method:       http.MethodPost,
			Path:         "/v1/auth",
			RawQuery:     "token=secret123&page=1",
			Headers:      map[string][]string{"Authorization": {"Bearer topsecret"}, "X-Custom-Secret": {"v1"}},
			Body:         reqBody,
			BodyEncoding: reqEnc,
			BodyBytes:    len(reqBody),
			BodySHA256:   reqSum,
		},
		Response: tape.ResponseRecord{
			Status:       http.StatusOK,
			Headers:      map[string][]string{"Set-Cookie": {"sid=abc"}},
			Body:         respBody,
			BodyEncoding: respEnc,
			BodyBytes:    len(respBody),
			BodySHA256:   respSum,
		},
	}

	redacted, n := r.RedactExchange(orig)
	if n < 5 {
		t.Fatalf("expected >= 5 redactions, got %d", n)
	}
	if orig.Request.Headers["Authorization"][0] != "Bearer topsecret" {
		t.Fatalf("original exchange headers were mutated")
	}
	if strings.Contains(redacted.Request.Body, liveKey) || strings.Contains(redacted.Response.Body, liveKey) {
		t.Fatalf("synthetic key leaked")
	}
	if strings.Contains(redacted.Request.RawQuery, "secret123") {
		t.Fatalf("query secret leaked: %s", redacted.Request.RawQuery)
	}
	if redacted.Request.BodySHA256 == orig.Request.BodySHA256 {
		t.Fatalf("expected updated BodySHA256 after redaction")
	}
}

func TestHighEntropyDetector(t *testing.T) {
	if IsHighEntropySecret("short", 4.2) {
		t.Errorf("short string should not trigger entropy detector")
	}
	if IsHighEntropySecret("aaaaaaaaaaaaaaaaaaaaaaaaaaaa", 4.2) {
		t.Errorf("low-entropy repeated string should not trigger")
	}
	if !IsHighEntropySecret("aB9$kL2mP8qR4tV6wX1yZ3cF5", 4.2) {
		t.Errorf("high-entropy mixed secret should trigger")
	}
}
