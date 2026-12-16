package tape

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEd25519SignAndVerifyLifecycle(t *testing.T) {
	dir := t.TempDir()
	privPath := filepath.Join(dir, "refract.key")
	pubPath := filepath.Join(dir, "refract.pub")
	otherPubPath := filepath.Join(dir, "other.pub")

	keyID, err := WriteKeyPair(privPath, pubPath)
	if err != nil {
		t.Fatalf("WriteKeyPair: %v", err)
	}
	if len(keyID) != 16 {
		t.Fatalf("unexpected keyID length: %q", keyID)
	}

	otherPub, _, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	_ = os.WriteFile(otherPubPath, otherPub, 0o644)

	tapePath := filepath.Join(dir, "signed.tape")
	tp := &Tape{
		Header:    Header{Generator: "test", RedactionMode: "off"},
		Exchanges: []Exchange{sampleExchange(0), sampleExchange(0)},
	}
	if err := WriteFile(tapePath, tp); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	// Unsigned verification must fail.
	if res, err := VerifyFileSignature(tapePath, pubPath); err != nil || res.Valid {
		t.Fatalf("expected unsigned tape verification failure, got res=%+v err=%v", res, err)
	}

	sigRec, err := SignFile(tapePath, privPath)
	if err != nil {
		t.Fatalf("SignFile: %v", err)
	}
	if sigRec.KeyID != keyID || sigRec.TotalExchanges != 2 {
		t.Fatalf("unexpected SignatureRecord: %+v", sigRec)
	}

	// Valid signature passes.
	res, err := VerifyFileSignature(tapePath, pubPath)
	if err != nil || !res.Valid {
		t.Fatalf("VerifyFileSignature failed: res=%+v err=%v", res, err)
	}

	// Re-signing replaces existing signature cleanly without duplicating lines.
	if _, err := SignFile(tapePath, privPath); err != nil {
		t.Fatalf("re-SignFile: %v", err)
	}
	res2, err := VerifyFileSignature(tapePath, pubPath)
	if err != nil || !res2.Valid {
		t.Fatalf("VerifyFileSignature after re-sign failed: res=%+v err=%v", res2, err)
	}

	// Wrong public key fails.
	wrongRes, err := VerifyFileSignature(tapePath, otherPubPath)
	if err != nil || wrongRes.Valid {
		t.Fatalf("expected wrong public key failure, got %+v err=%v", wrongRes, err)
	}

	// Tampering any body byte fails both Merkle and signature checks.
	tamperedPath := filepath.Join(dir, "tampered.tape")
	raw, _ := os.ReadFile(tapePath)
	_ = os.WriteFile(tamperedPath, []byte(strings.Replace(string(raw), "ord_1", "ord_X", 1)), 0o644)

	tamperedRes, err := VerifyFileSignature(tamperedPath, pubPath)
	if err != nil || tamperedRes.Valid {
		t.Fatalf("expected tampered tape failure, got %+v err=%v", tamperedRes, err)
	}

	// Refusing to sign tampered tape.
	if _, err := SignFile(tamperedPath, privPath); err == nil {
		t.Fatal("expected SignFile to refuse signing invalid tape")
	}
}
