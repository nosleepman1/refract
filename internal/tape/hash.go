package tape

import (
	"fmt"

	"github.com/nosleepman1/refract/internal/canonical"
)

// ComputeEntryHash computes the cryptographic Merkle link hash for an exchange
// chained onto prevHash. PrevHash, EntryHash, and ID are excluded from the
// preimage so ID can be derived deterministically from EntryHash.
func ComputeEntryHash(prevHash string, ex Exchange) (string, error) {
	if prevHash == "" {
		prevHash = GenesisHash
	}
	clean := ex
	clean.PrevHash = ""
	clean.EntryHash = ""
	clean.ID = ""

	payload, err := canonical.Marshal(clean)
	if err != nil {
		return "", fmt.Errorf("canonicalize exchange %d: %w", ex.Seq, err)
	}

	preimage := make([]byte, 0, len(prevHash)+1+len(payload))
	preimage = append(preimage, prevHash...)
	preimage = append(preimage, ':')
	preimage = append(preimage, payload...)
	return canonical.HashBytes(preimage), nil
}

// ComputeExchangeID returns a deterministic 12-hex identifier derived from an
// entry hash.
func ComputeExchangeID(entryHash string) string {
	if len(entryHash) < 12 {
		return entryHash
	}
	return "ex_" + entryHash[:12]
}
