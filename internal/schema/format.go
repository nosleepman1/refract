package schema

import (
	"net/mail"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

var reFormatUUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
var reFormatDate = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

// DetectStringFormat infers an OpenAPI 3.1 / JSON Schema string format when s
// matches a canonical format such as uuid, date-time, date, email, uri, or ipv4.
func DetectStringFormat(s string) string {
	if s == "" {
		return ""
	}
	if reFormatUUID.MatchString(s) {
		return "uuid"
	}
	if reFormatDate.MatchString(s) {
		if _, err := time.Parse("2006-01-02", s); err == nil {
			return "date"
		}
	}
	if strings.Contains(s, "T") && (strings.HasSuffix(s, "Z") || strings.ContainsAny(s, "+-")) {
		if _, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return "date-time"
		}
	}
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		return "uri"
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		if addr.Is4() {
			return "ipv4"
		}
		return "ipv6"
	}
	if strings.Contains(s, "@") && !strings.ContainsAny(s, " \t\n") {
		if parsed, err := mail.ParseAddress(s); err == nil && parsed.Address == s {
			if parts := strings.SplitN(s, "@", 2); len(parts) == 2 && strings.Contains(parts[1], ".") {
				return "email"
			}
		}
	}
	return ""
}
