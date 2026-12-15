package redact

import (
	"math"
	"unicode"
)

// ShannonEntropy computes the Shannon entropy (bits per character) of s.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	var entropy float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// IsHighEntropySecret returns true when s meets length, entropy, and character-class
// diversity thresholds indicative of a generated secret or API key.
func IsHighEntropySecret(s string, threshold float64) bool {
	if len(s) < 20 {
		return false
	}
	if threshold <= 0 {
		threshold = 4.2
	}
	classes := charClasses(s)
	if classes < 2 {
		return false
	}
	return ShannonEntropy(s) >= threshold
}

func charClasses(s string) int {
	var hasLower, hasUpper, hasDigit, hasSymbol bool
	for _, r := range s {
		switch {
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsDigit(r):
			hasDigit = true
		case !unicode.IsSpace(r):
			hasSymbol = true
		}
	}
	total := 0
	for _, b := range []bool{hasLower, hasUpper, hasDigit, hasSymbol} {
		if b {
			total++
		}
	}
	return total
}
