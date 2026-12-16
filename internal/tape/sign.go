package tape

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

const signatureAlgorithm = "ed25519"

// GenerateKeyPair generates a fresh Ed25519 key pair encoded as PKCS#8/PKIX PEM
// along with a deterministic 16-hex public key fingerprint (KeyID).
func GenerateKeyPair() (pubPEM, privPEM []byte, keyID string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, "", fmt.Errorf("generate ed25519 key: %w", err)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, "", fmt.Errorf("marshal private key: %w", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, nil, "", fmt.Errorf("marshal public key: %w", err)
	}

	privPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
	pubPEM = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	keyID = computeKeyID(pub)
	return pubPEM, privPEM, keyID, nil
}

// WriteKeyPair writes an Ed25519 private key (0600) and public key (0644) to disk.
func WriteKeyPair(privPath, pubPath string) (string, error) {
	pubPEM, privPEM, keyID, err := GenerateKeyPair()
	if err != nil {
		return "", err
	}
	for _, p := range []string{privPath, pubPath} {
		dir := filepath.Dir(p)
		if dir != "." && dir != "" {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return "", fmt.Errorf("mkdir %s: %w", dir, err)
			}
		}
	}
	if err := os.WriteFile(privPath, privPEM, 0o600); err != nil {
		return "", fmt.Errorf("write private key %s: %w", privPath, err)
	}
	if err := os.WriteFile(pubPath, pubPEM, 0o644); err != nil {
		return "", fmt.Errorf("write public key %s: %w", pubPath, err)
	}
	return keyID, nil
}

// SignTape verifies the Merkle chain of t and computes an Ed25519 SignatureRecord.
func SignTape(t *Tape, privPEM []byte) (*SignatureRecord, error) {
	if t == nil {
		return nil, errors.New("sign tape: nil tape")
	}
	audit := Verify(t)
	if !audit.Valid {
		return nil, fmt.Errorf("sign tape: refusing to sign invalid tape (%d violation(s))", len(audit.Violations))
	}

	priv, pub, err := parsePrivateKeyPEM(privPEM)
	if err != nil {
		return nil, err
	}
	msg := signaturePayload(audit.TipHash, audit.TotalExchanges)
	sig := ed25519.Sign(priv, msg)

	return &SignatureRecord{
		Algorithm:       signatureAlgorithm,
		KeyID:           computeKeyID(pub),
		TipHash:         audit.TipHash,
		TotalExchanges:  audit.TotalExchanges,
		SignedAt:        time.Now().UTC(),
		SignatureBase64: base64.StdEncoding.EncodeToString(sig),
	}, nil
}

// SignFile verifies tapePath, signs its Merkle tip using privPath, and writes/replaces
// the trailing signature NDJSON line.
func SignFile(tapePath, privPath string) (*SignatureRecord, error) {
	privPEM, err := os.ReadFile(privPath)
	if err != nil {
		return nil, fmt.Errorf("read private key %s: %w", privPath, err)
	}
	t, err := ReadFile(tapePath)
	if err != nil {
		return nil, err
	}
	sigRec, err := SignTape(t, privPEM)
	if err != nil {
		return nil, err
	}

	raw, err := os.ReadFile(tapePath)
	if err != nil {
		return nil, fmt.Errorf("read tape %s: %w", tapePath, err)
	}
	cleaned := stripExistingSignatures(raw)
	line, err := json.Marshal(Envelope{Kind: "signature", Signature: sigRec})
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	out.Write(cleaned)
	if out.Len() > 0 && out.Bytes()[out.Len()-1] != '\n' {
		out.WriteByte('\n')
	}
	out.Write(line)
	out.WriteByte('\n')

	if err := os.WriteFile(tapePath, out.Bytes(), 0o644); err != nil {
		return nil, fmt.Errorf("write signed tape %s: %w", tapePath, err)
	}
	return sigRec, nil
}

// VerifySignature checks t's Merkle chain and verifies t.Signature against pubPEM.
func VerifySignature(t *Tape, pubPEM []byte) error {
	if t == nil {
		return errors.New("verify signature: nil tape")
	}
	audit := Verify(t)
	if !audit.Valid {
		return fmt.Errorf("verify signature: merkle chain invalid (%d violation(s))", len(audit.Violations))
	}
	if t.Signature == nil {
		return errors.New("verify signature: tape is unsigned")
	}
	if t.Signature.Algorithm != signatureAlgorithm {
		return fmt.Errorf("verify signature: unsupported algorithm %q", t.Signature.Algorithm)
	}
	if t.Signature.TipHash != audit.TipHash || t.Signature.TotalExchanges != audit.TotalExchanges {
		return fmt.Errorf("verify signature: tip/count mismatch (signed tip=%s/%d, actual=%s/%d)",
			t.Signature.TipHash, t.Signature.TotalExchanges, audit.TipHash, audit.TotalExchanges)
	}

	pub, err := parsePublicKeyPEM(pubPEM)
	if err != nil {
		return err
	}
	sigBytes, err := base64.StdEncoding.DecodeString(t.Signature.SignatureBase64)
	if err != nil {
		return fmt.Errorf("decode signature: %w", err)
	}
	msg := signaturePayload(audit.TipHash, audit.TotalExchanges)
	if !ed25519.Verify(pub, msg, sigBytes) {
		return errors.New("verify signature: ed25519 signature mismatch")
	}
	return nil
}

// VerifyFileSignature audits tapePath's Merkle chain and verifies its Ed25519 signature
// against pubPath, recording any signature failure inside the returned AuditResult.
func VerifyFileSignature(tapePath, pubPath string) (AuditResult, error) {
	pubPEM, err := os.ReadFile(pubPath)
	if err != nil {
		return AuditResult{}, fmt.Errorf("read public key %s: %w", pubPath, err)
	}
	t, err := ReadFile(tapePath)
	if err != nil {
		return AuditResult{}, err
	}
	res := Verify(t)
	if err := VerifySignature(t, pubPEM); err != nil {
		res.Valid = false
		res.Violations = append(res.Violations, AuditViolation{
			Seq:     0,
			Field:   "signature",
			Message: err.Error(),
		})
	}
	return res, nil
}

func signaturePayload(tipHash string, totalExchanges int) []byte {
	return []byte("refract/v1:" + tipHash + ":" + strconv.Itoa(totalExchanges))
}

func computeKeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

func parsePrivateKeyPEM(raw []byte) (ed25519.PrivateKey, ed25519.PublicKey, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, nil, errors.New("parse private key: invalid PEM block")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse private key: %w", err)
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, nil, errors.New("parse private key: expected Ed25519 private key")
	}
	pub := priv.Public().(ed25519.PublicKey)
	return priv, pub, nil
}

func parsePublicKeyPEM(raw []byte) (ed25519.PublicKey, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("parse public key: invalid PEM block")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse public key: %w", err)
	}
	pub, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("parse public key: expected Ed25519 public key")
	}
	return pub, nil
}

func stripExistingSignatures(raw []byte) []byte {
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 64*1024), maxTapeLineBytes)
	var buf bytes.Buffer
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var env struct {
			Kind string `json:"kind"`
		}
		if json.Unmarshal(line, &env) == nil && env.Kind == "signature" {
			continue
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}
