package tape

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const maxTapeLineBytes = 16 * 1024 * 1024 // 16 MiB per NDJSON record

// Writer appends exchanges sequentially to an NDJSON tape stream while
// maintaining a tamper-evident Merkle hash chain.
type Writer struct {
	mu      sync.Mutex
	w       io.Writer
	closer  io.Closer
	bw      *bufio.Writer
	seq     int
	tipHash string
	closed  bool
}

// NewWriter initializes a streaming tape writer and writes the header record.
func NewWriter(w io.Writer, hdr Header) (*Writer, error) {
	if w == nil {
		return nil, errors.New("tape writer: nil io.Writer")
	}
	if hdr.Version == "" {
		hdr.Version = FormatVersion
	}
	if hdr.CreatedAt.IsZero() {
		hdr.CreatedAt = time.Now().UTC()
	}
	if hdr.GenesisHash == "" {
		hdr.GenesisHash = GenesisHash
	}

	bw := bufio.NewWriter(w)
	wr := &Writer{
		w:       w,
		bw:      bw,
		tipHash: hdr.GenesisHash,
	}
	if err := wr.writeEnvelope(Envelope{Kind: "header", Header: &hdr}); err != nil {
		return nil, fmt.Errorf("write tape header: %w", err)
	}
	return wr, nil
}

// CreateFile creates or truncates a tape file at path and writes its header.
func CreateFile(path string, hdr Header) (*Writer, error) {
	dir := filepath.Dir(path)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("create tape directory %s: %w", dir, err)
		}
	}
	f, err := os.Create(path)
	if err != nil {
		return nil, fmt.Errorf("create tape file %s: %w", path, err)
	}
	wr, err := NewWriter(f, hdr)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	wr.closer = f
	return wr, nil
}

// Append chains ex onto the current Merkle tip, writes it as a single NDJSON
// line, flushes, and returns the finalized Exchange copy.
func (w *Writer) Append(ex Exchange) (Exchange, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return Exchange{}, errors.New("tape writer: already closed")
	}
	w.seq++
	ex.Seq = w.seq
	if ex.Timestamp.IsZero() {
		ex.Timestamp = time.Now().UTC()
	}
	ex.PrevHash = w.tipHash
	hash, err := ComputeEntryHash(w.tipHash, ex)
	if err != nil {
		return Exchange{}, err
	}
	ex.EntryHash = hash
	ex.ID = ComputeExchangeID(hash)

	if err := w.writeEnvelope(Envelope{Kind: "exchange", Exchange: &ex}); err != nil {
		return Exchange{}, fmt.Errorf("write exchange %d: %w", ex.Seq, err)
	}
	w.tipHash = hash
	return ex, nil
}

func (w *Writer) writeEnvelope(env Envelope) error {
	line, err := json.Marshal(env)
	if err != nil {
		return err
	}
	if _, err := w.bw.Write(line); err != nil {
		return err
	}
	if err := w.bw.WriteByte('\n'); err != nil {
		return err
	}
	return w.bw.Flush()
}

// TipHash returns the latest Merkle hash in the chain.
func (w *Writer) TipHash() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.tipHash
}

// Count returns the number of exchanges written so far.
func (w *Writer) Count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.seq
}

// Close flushes buffered bytes and closes any underlying file handle.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	flushErr := w.bw.Flush()
	var closeErr error
	if w.closer != nil {
		closeErr = w.closer.Close()
	}
	return errors.Join(flushErr, closeErr)
}

// Read parses an NDJSON tape stream from r into memory.
func Read(r io.Reader) (*Tape, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), maxTapeLineBytes)

	var out Tape
	hasHeader := false
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		raw := scanner.Bytes()
		if len(raw) == 0 {
			continue
		}
		var env Envelope
		if err := json.Unmarshal(raw, &env); err != nil {
			return nil, fmt.Errorf("parse tape line %d: %w", lineNum, err)
		}
		switch env.Kind {
		case "header":
			if env.Header == nil {
				return nil, fmt.Errorf("tape line %d: missing header payload", lineNum)
			}
			out.Header = *env.Header
			hasHeader = true
		case "exchange":
			if env.Exchange == nil {
				return nil, fmt.Errorf("tape line %d: missing exchange payload", lineNum)
			}
			out.Exchanges = append(out.Exchanges, *env.Exchange)
		case "signature":
			if env.Signature == nil {
				return nil, fmt.Errorf("tape line %d: missing signature payload", lineNum)
			}
			out.Signature = env.Signature
		default:
			return nil, fmt.Errorf("tape line %d: unknown record kind %q", lineNum, env.Kind)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan tape: %w", err)
	}
	if !hasHeader {
		return nil, errors.New("tape missing header record")
	}
	return &out, nil
}

// ReadFile opens and parses a tape file at path.
func ReadFile(path string) (*Tape, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open tape %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	return Read(f)
}

// WriteFile writes t to path, recomputing a clean Merkle hash chain.
func WriteFile(path string, t *Tape) error {
	if t == nil {
		return errors.New("write tape: nil tape")
	}
	wr, err := CreateFile(path, t.Header)
	if err != nil {
		return err
	}
	for _, ex := range t.Exchanges {
		if _, err := wr.Append(ex); err != nil {
			_ = wr.Close()
			return err
		}
	}
	return wr.Close()
}
