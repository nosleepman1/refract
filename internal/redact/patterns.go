package redact

import (
	"regexp"
	"strings"
)

type patternRule struct {
	Category string
	Regex    *regexp.Regexp
	Validate func(match string) bool
}

var secretRules = []patternRule{
	{
		Category: "pem",
		Regex:    regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
	},
	{
		Category: "aws",
		Regex:    regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
	},
	{
		Category: "github",
		Regex:    regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`),
	},
	{
		Category: "stripe",
		Regex:    regexp.MustCompile(`\b[sr]k_(?:live|test)_[0-9a-zA-Z]{16,}\b`),
	},
	{
		Category: "jwt",
		Regex:    regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`),
	},
	{
		Category: "bearer",
		Regex:    regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*`),
	},
	{
		Category: "basic",
		Regex:    regexp.MustCompile(`(?i)\bBasic\s+[A-Za-z0-9+/=]{8,}`),
	},
	{
		Category: "card",
		Regex:    regexp.MustCompile(`\b(?:\d[ -]*?){13,19}\b`),
		Validate: passesLuhn,
	},
}

var emailRule = patternRule{
	Category: "email",
	Regex:    regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`),
}

// passesLuhn checks whether digit characters in candidate satisfy the Luhn
// checksum used by payment card primary account numbers (PANs).
func passesLuhn(candidate string) bool {
	digits := make([]int, 0, len(candidate))
	for i := 0; i < len(candidate); i++ {
		c := candidate[i]
		if c >= '0' && c <= '9' {
			digits = append(digits, int(c-'0'))
		} else if c != ' ' && c != '-' {
			return false
		}
	}
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := digits[i]
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}

var defaultSensitiveHeaders = map[string]struct{}{
	"authorization":       {},
	"proxy-authorization": {},
	"cookie":              {},
	"set-cookie":          {},
	"x-api-key":           {},
	"x-auth-token":        {},
	"x-secret-key":        {},
	"x-csrf-token":        {},
}

var defaultSensitiveKeySubstrings = []string{
	"password",
	"passwd",
	"secret",
	"token",
	"api_key",
	"apikey",
	"private_key",
	"client_secret",
	"access_key",
	"refresh_token",
	"authorization",
	"credential",
}

func isSensitiveKey(key string, extra map[string]struct{}) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	if lower == "" {
		return false
	}
	if _, ok := extra[lower]; ok {
		return true
	}
	for _, sub := range defaultSensitiveKeySubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}
