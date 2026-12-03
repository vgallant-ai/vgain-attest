package binding

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

// A replica's real answer (2 Dec 2026): the TLS key's SPKI SHA-256, the
// nonce sent, and the digest the enclave put in REPORTDATA, also recomputed
// with openssl, xxd and sha256sum as the "Verify Without Our Tool" page does.
const (
	vecSPKI   = "3bab9027a6e7cdb252eb7e348a9b870317d6be3b8c52d499a0d10c9736ca6431"
	vecNonce  = "2de6ea48250e7eceadac0e9bb631a360a1be9e537c10f2276e8bf7e07219e0d9"
	vecDigest = "89813967deae94d91d38db128de1e0daca0e0f46efd8345604f85beaa1e24511"
)

func unhex32(t *testing.T, s string) [32]byte {
	t.Helper()
	var out [32]byte
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		t.Fatalf("%q", s)
	}
	copy(out[:], b)
	return out
}

func TestDigestVector(t *testing.T) {
	n := unhex32(t, vecNonce)
	d := Digest(unhex32(t, vecSPKI), n[:])
	if hex.EncodeToString(d[:]) != vecDigest {
		t.Fatalf("digest %x", d)
	}
	if string(ReportData(d)) != vecDigest {
		t.Fatal("REPORTDATA is not the digest's 64 hex characters")
	}
}

// answer builds an attest-v1 answer around a synthetic quote whose
// REPORTDATA is rd and GPU evidence for gpuNonce.
func answer(t *testing.T, nonce, spki, bind string, rd []byte, gpuNonce string) []byte {
	t.Helper()
	q := make([]byte, 48+584+64)
	copy(q[48+520:], rd)
	g, _ := json.Marshal(map[string]any{"nonce": gpuNonce, "arch": "BLACKWELL", "evidence_list": []any{}})
	b64 := base64.RawURLEncoding.EncodeToString
	b, _ := json.Marshal(map[string]any{
		"format": "attest-v1", "nonce": nonce, "spki_sha256": spki, "binding": bind,
		"evidence": map[string]any{
			"__cmwc_t": CollectionType,
			"tdx":      []string{MediaTDXQuote, b64(q)},
			"gpu":      []string{MediaGPUEvidence, b64(g)},
		},
		"release": map[string]string{"name": "vpc-2026.12.03-3", "slot": "r00"},
	})
	return b
}

func TestCheck(t *testing.T) {
	spki, n := unhex32(t, vecSPKI), unhex32(t, vecNonce)
	good := []byte(vecDigest)
	other := strings.Repeat("ab", 32)
	for _, c := range []struct {
		name string
		body []byte
		key  [32]byte
		want string // "" = passes
	}{
		{"bound", answer(t, vecNonce, vecSPKI, vecDigest, good, vecDigest), spki, ""},
		{"answer for another nonce", answer(t, other, vecSPKI, vecDigest, good, vecDigest), spki, "not ours"},
		{"REPORTDATA for another key", answer(t, vecNonce, vecSPKI, vecDigest, good, vecDigest), unhex32(t, other), "REPORTDATA"},
		{"REPORTDATA zero", answer(t, vecNonce, vecSPKI, vecDigest, make([]byte, 64), vecDigest), spki, "REPORTDATA"},
		{"binding field differs", answer(t, vecNonce, vecSPKI, other, good, vecDigest), spki, "binding field"},
		{"GPU evidence for another nonce", answer(t, vecNonce, vecSPKI, vecDigest, good, other), spki, "GPU evidence is for nonce"},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, err := Parse(c.body)
			if err != nil {
				t.Fatal(err)
			}
			_, err = a.Check(c.key, n[:])
			switch {
			case c.want == "" && err != nil:
				t.Fatal(err)
			case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
				t.Fatalf("got %v, want an error containing %q", err, c.want)
			}
		})
	}
	if _, err := Parse([]byte(`{"format":"attest-v2"}`)); err == nil {
		t.Fatal("another format parsed")
	}
}
