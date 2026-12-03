// Package binding reads a replica's GET /v1/attestation answer and checks
// the attest-v1 binding: that its evidence was made for this TLS key and the
// caller's nonce.
//
//	digest     = SHA-256("attest-v1" || 0x00 || SHA-256(leaf SubjectPublicKeyInfo, DER) || nonce)
//	REPORTDATA = the 64 lowercase hex characters of digest (ASCII)
//	GPU nonce  = digest
//
// Anyone can recompute the digest with openssl and sha256sum; the "Verify
// Without Our Tool" page shows how.
package binding

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

const (
	Label          = "attest-v1"
	CollectionType = "tag:vgallant.ai,2026:vgain-private-compute/attest-v1"

	MediaTDXQuote    = "application/vnd.vgain.tdx-quote"
	MediaCCEventLog  = "application/vnd.vgain.cc-eventlog+json"
	MediaGPUEvidence = "application/vnd.vgain.nvidia-gpu-evidence+json"
)

// Digest is the attest-v1 binding of a TLS key (its SPKI's SHA-256) and a
// nonce.
func Digest(spkiSHA256 [32]byte, nonce []byte) [32]byte {
	in := make([]byte, 0, len(Label)+1+32+len(nonce))
	in = append(in, Label...)
	in = append(in, 0)
	in = append(in, spkiSHA256[:]...)
	in = append(in, nonce...)
	return sha256.Sum256(in)
}

// ReportData is the REPORTDATA a quote carries for digest d.
func ReportData(d [32]byte) []byte { return []byte(hex.EncodeToString(d[:])) }

// Release is what the replica says it runs. It is a claim: the release check
// compares the quote with that release's signed manifest.
type Release struct {
	Name                string `json:"name"`
	Slot                string `json:"slot"`
	Model               string `json:"model"`
	KeylistSignerSHA256 string `json:"keylist_signer_sha256"`
}

// Answer is a GET /v1/attestation answer.
type Answer struct {
	Format     string                     `json:"format"`
	Nonce      string                     `json:"nonce"`
	SPKISHA256 string                     `json:"spki_sha256"`
	Binding    string                     `json:"binding"`
	Evidence   map[string]json.RawMessage `json:"evidence"`
	Release    Release                    `json:"release"`
	At         string                     `json:"at"`

	Quote []byte // the TDX quote (evidence "tdx")
	GPU   []byte // the NRAS request body (evidence "gpu"); nil when not sent
}

// Parse reads an answer and decodes its TDX quote and GPU evidence.
func Parse(body []byte) (*Answer, error) {
	var a Answer
	if err := json.Unmarshal(body, &a); err != nil {
		return nil, fmt.Errorf("attestation answer: %w", err)
	}
	if a.Format != Label {
		return nil, fmt.Errorf("attestation answer format %q, want %q", a.Format, Label)
	}
	var ct string
	if json.Unmarshal(a.Evidence["__cmwc_t"], &ct) != nil || ct != CollectionType {
		return nil, errors.New("the evidence is not an attest-v1 collection")
	}
	var err error
	if a.Quote, err = entry(a.Evidence, "tdx", MediaTDXQuote); err != nil {
		return nil, err
	}
	if _, ok := a.Evidence["gpu"]; ok {
		if a.GPU, err = entry(a.Evidence, "gpu", MediaGPUEvidence); err != nil {
			return nil, err
		}
	}
	return &a, nil
}

// entry decodes one CMW collection entry: [media type, base64url value].
func entry(coll map[string]json.RawMessage, key, media string) ([]byte, error) {
	var cmw []string
	if err := json.Unmarshal(coll[key], &cmw); err != nil || len(cmw) != 2 {
		return nil, fmt.Errorf("no %s evidence", key)
	}
	if cmw[0] != media {
		return nil, fmt.Errorf("%s evidence has media type %q, want %q", key, cmw[0], media)
	}
	b, err := base64.RawURLEncoding.DecodeString(cmw[1])
	if err != nil {
		return nil, fmt.Errorf("%s evidence encoding: %w", key, err)
	}
	return b, nil
}

// QuoteReportData reads a TDX v4 quote's REPORTDATA (header 48 bytes, then
// the TD report body with REPORTDATA at 520).
func QuoteReportData(q []byte) ([]byte, error) {
	const at = 48 + 520
	if len(q) < at+64 {
		return nil, errors.New("quote too short")
	}
	return q[at : at+64], nil
}

// GPUNonce is the nonce the GPU evidence was made for.
func GPUNonce(gpu []byte) (string, error) {
	var r struct {
		Nonce string `json:"nonce"`
	}
	if err := json.Unmarshal(gpu, &r); err != nil {
		return "", fmt.Errorf("GPU evidence: %w", err)
	}
	return r.Nonce, nil
}

// Check checks that an answer's evidence is bound to the TLS key the caller
// saw (spki, the SHA-256 of the connection's leaf SPKI) and the caller's
// nonce. It returns the digest. The answer's own spki_sha256, nonce and
// binding fields are compared too, but it is REPORTDATA (signed by the CPU)
// and the GPU nonce (signed by the GPU) that carry the proof.
func (a *Answer) Check(spki [32]byte, nonce []byte) ([32]byte, error) {
	d := Digest(spki, nonce)
	if a.Nonce != hex.EncodeToString(nonce) {
		return d, fmt.Errorf("the answer is for nonce %s, not ours (%s): it was made earlier or for someone else", a.Nonce, hex.EncodeToString(nonce))
	}
	rd, err := QuoteReportData(a.Quote)
	if err != nil {
		return d, err
	}
	if !bytes.Equal(rd, ReportData(d)) {
		return d, fmt.Errorf("the quote's REPORTDATA %q is not hex(SHA-256(\"attest-v1\" 0x00 key nonce)) = %s for this TLS key and our nonce", rd, hex.EncodeToString(d[:]))
	}
	if a.Binding != hex.EncodeToString(d[:]) {
		return d, fmt.Errorf("the answer's binding field %s is not the digest %s", a.Binding, hex.EncodeToString(d[:]))
	}
	if a.GPU != nil {
		gn, err := GPUNonce(a.GPU)
		if err != nil {
			return d, err
		}
		if gn != hex.EncodeToString(d[:]) {
			return d, fmt.Errorf("the GPU evidence is for nonce %s, not the digest %s", gn, hex.EncodeToString(d[:]))
		}
	}
	return d, nil
}
