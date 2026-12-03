// Package chain checks a replica's certificate against the public
// attestation log: the issuance record for the certificate, the genesis
// record of the broker that signed it, both records' Rekor entries, and the
// TDX quotes inside them.
//
// PROVENANCE: the record formats and checks are copied from VGAIN Private
// Compute internal/record and tools/internal/{store,tlog} (the brokers write
// these records; the auditor checks them the same way).
package chain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// IndexFormat names the store's index layout.
const IndexFormat = "vgain-private-compute-transparency-index-v1"

// Index is the store's index.json.
type Index struct {
	Format  string    `json:"format"`
	Updated time.Time `json:"updated"`
	Rekor   string    `json:"rekor"`
	Records []Entry   `json:"records"`
}

// Entry is one logged record.
type Entry struct {
	SHA256   string    `json:"record_sha256"`
	Type     string    `json:"type"` // "genesis" or "issuance"
	Broker   string    `json:"broker"`
	Release  string    `json:"release"`
	KeyID    string    `json:"key_id"`
	Time     time.Time `json:"time"`
	Bundle   string    `json:"bundle"`
	LogIndex int64     `json:"rekor_log_index"`

	StatementSHA256 string `json:"statement_sha256,omitempty"`
	MRConfigID      string `json:"mr_config_id,omitempty"`

	Genesis    string    `json:"genesis_statement_sha256,omitempty"`
	Slot       string    `json:"slot,omitempty"`
	Serial     string    `json:"serial,omitempty"`
	SPKISHA256 string    `json:"spki_sha256,omitempty"`
	LeafSHA256 string    `json:"leaf_sha256,omitempty"`
	Names      []string  `json:"names,omitempty"`
	NotAfter   time.Time `json:"not_after,omitzero"`
}

// Reader reads the store, from a directory or over HTTPS.
type Reader interface {
	Get(path string) ([]byte, error)
}

var safePath = regexp.MustCompile(`^(index\.json|sha256/[0-9a-f]{64}|bundles/[0-9a-f]{64}\.json|releases/[a-z0-9][a-z0-9.-]{0,62}\.json(\.sigstore\.json)?)$`)

// Dir is a store (or a copy of one) on disk.
type Dir string

func (d Dir) Get(p string) ([]byte, error) {
	if !safePath.MatchString(p) {
		return nil, fmt.Errorf("store: path %q", p)
	}
	return os.ReadFile(filepath.Join(string(d), p))
}

// HTTP is a published store.
type HTTP struct {
	Base string
	HC   *http.Client
}

func (h HTTP) Get(p string) ([]byte, error) {
	if !safePath.MatchString(p) {
		return nil, fmt.Errorf("store: path %q", p)
	}
	hc := h.HC
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second}
	}
	resp, err := hc.Get(strings.TrimSuffix(h.Base, "/") + "/" + p)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == 404 {
		return nil, fmt.Errorf("%s: %w", p, os.ErrNotExist)
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("%s: HTTP %d", p, resp.StatusCode)
	}
	return b, nil
}

// Open is a Dir for a directory, else an HTTP store.
func Open(where string) Reader {
	if strings.HasPrefix(where, "https://") || strings.HasPrefix(where, "http://") {
		return HTTP{Base: where}
	}
	return Dir(where)
}

// ReadIndex reads index.json.
func ReadIndex(r Reader) (*Index, error) {
	b, err := r.Get("index.json")
	if err != nil {
		return nil, fmt.Errorf("store index: %w", err)
	}
	var ix Index
	if err := json.Unmarshal(b, &ix); err != nil || ix.Format != IndexFormat {
		return nil, errors.New("store: index.json is not a v1 index")
	}
	return &ix, nil
}

// Blob reads a blob and checks its SHA-256.
func Blob(r Reader, h string) ([]byte, error) {
	if len(h) != 64 {
		return nil, fmt.Errorf("blob name %q is not a SHA-256", h)
	}
	b, err := r.Get("sha256/" + h)
	if err != nil {
		return nil, fmt.Errorf("blob %s: %w", h, err)
	}
	if SHA256Hex(b) != h {
		return nil, fmt.Errorf("blob %s has another SHA-256", h)
	}
	return b, nil
}

// SHA256Hex is the hex SHA-256 of b.
func SHA256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
