// Package receipt checks one answer's AIR v1 receipt (an attested inference
// receipt, draft-tsyrulnikov-rats-attested-inference-receipt): its signature
// and claims, that its key is bound into the enclave's quote, that the
// enclave passes the six checks of package check, and that the model it
// names is the one the enclave's release mounts. When the enclave's document
// binds an ML-DSA-65 key too, the receipt's post-quantum countersignature
// (RFC 9338 with RFC 9964) is required and checked. The command-line tool and
// the web verifier both call Verify.
package receipt

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/vgallant-ai/vgain-attest/internal/air"
	"github.com/vgallant-ai/vgain-attest/internal/binding"
	"github.com/vgallant-ai/vgain-attest/internal/chain"
	"github.com/vgallant-ai/vgain-attest/internal/check"
)

// NotGiven marks an optional check whose input was not supplied. It does
// not change the verdict.
const NotGiven check.Status = "NOT GIVEN"

// Doc is GET /v1/air/attestation: an enclave's receipt key (and, in format
// air-key-v2, its ML-DSA-65 key) and the attest-v1 evidence whose nonce binds
// them.
type Doc struct {
	Format             string          `json:"format"`
	Profile            string          `json:"profile"`
	ReceiptKey         string          `json:"receipt_key"`
	ReceiptKeyPQ       string          `json:"receipt_key_pq,omitempty"`
	ReceiptKeyPQAlg    string          `json:"receipt_key_pq_alg,omitempty"`
	KeyNonce           string          `json:"key_nonce"`
	AttestationDocHash string          `json:"attestation_doc_hash"`
	Attestation        json.RawMessage `json:"attestation"`
}

// Result is a whole receipt verification.
type Result struct {
	ReceiptID     string        `json:"receipt_id"`
	IssuedAt      time.Time     `json:"issued_at"`
	Issuer        string        `json:"issuer"`
	Model         string        `json:"model"`
	ModelVersion  string        `json:"model_version"`
	ModelHash     string        `json:"model_hash"`
	Release       string        `json:"release"`
	Sequence      uint64        `json:"sequence_number"`
	SecurityMode  string        `json:"security_mode"`
	ReceiptKey    string        `json:"receipt_key"`
	PostQuantum   string        `json:"post_quantum"` // "ML-DSA-65" when checked, "" when the enclave has no such key
	Verdict       check.Status  `json:"verdict"`
	Checks        []check.Item  `json:"checks"`
	Enclave       *check.Result `json:"enclave,omitempty"`
	ReceiptSHA256 string        `json:"receipt_sha256"`
	At            time.Time     `json:"checked_at"`
}

func (r *Result) add(name string, s check.Status, f string, a ...any) {
	r.Checks = append(r.Checks, check.Item{Name: name, Status: s, Detail: fmt.Sprintf(f, a...)})
}

// Fail is a result for a receipt that could not be read at all.
func Fail(err error) *Result {
	r := &Result{At: time.Now().UTC(), Verdict: check.Fail}
	r.add("receipt", check.Fail, "%v", err)
	return r
}

// Exit is the command-line exit code: 0 pass, 1 fail, 3 passed with a waiver.
func (r *Result) Exit() int {
	switch r.Verdict {
	case check.Pass:
		return 0
	case check.Waived:
		return 3
	}
	return 1
}

// Input is one receipt to check and what it is checked against.
type Input struct {
	Receipt  []byte        // the receipt (COSE_Sign1, CBOR)
	PQ       []byte        // its ML-DSA-65 countersignature (CBOR or base64url); nil: none given
	Doc      []byte        // the signing enclave's Doc (JSON)
	Request  []byte        // the request body sent; nil: not checked
	Response []byte        // the answer bytes received; nil: not checked
	Nonce    []byte        // the AIR-Nonce sent; nil: none
	MaxAge   time.Duration // 0: no limit
	// AllowEvaluation accepts a test enclave's receipt as a waiver.
	AllowEvaluation bool
}

// Verify checks the receipt (AIR v1, layers 1 to 4), that its key is the one
// the enclave's quote binds, that its measurements and model are the quote's
// and the release's, and then the enclave itself with check.Run. o carries
// the trust settings (store, Intel getter, NRAS, Sigstore, manifests); its
// Answer, Nonce and Leaf are set here.
func Verify(ctx context.Context, in Input, o check.Options) *Result {
	sum := sha256.Sum256(in.Receipt)
	r := &Result{At: time.Now().UTC(), ReceiptSHA256: hex.EncodeToString(sum[:])}
	defer r.verdict(in.AllowEvaluation)

	var doc Doc
	if err := json.Unmarshal(in.Doc, &doc); err != nil || (doc.Format != air.KeyLabel && doc.Format != air.KeyLabelPQ) {
		r.add("receipt-key", check.Fail, "the receipt document is not an %s or %s document", air.KeyLabelPQ, air.KeyLabel)
		return r
	}
	pub, err := hex.DecodeString(doc.ReceiptKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		r.add("receipt-key", check.Fail, "the receipt document's receipt_key is not an Ed25519 public key")
		return r
	}
	r.ReceiptKey = doc.ReceiptKey
	// An air-key-v2 enclave binds an ML-DSA-65 key as well, and countersigns
	// every receipt with it.
	var pq *mldsa.PublicKey
	label, kn := air.KeyLabel, air.KeyNonce(pub)
	if doc.Format == air.KeyLabelPQ {
		b, err := hex.DecodeString(doc.ReceiptKeyPQ)
		if err == nil && doc.ReceiptKeyPQAlg == air.AlgNamePQ {
			pq, err = air.ParsePublicPQ(b)
		}
		if err != nil || pq == nil {
			r.add("receipt-key", check.Fail, "the receipt document's receipt_key_pq is not an %s public key", air.AlgNamePQ)
			return r
		}
		label, kn = air.KeyLabelPQ, air.KeyNoncePQ(pub, pq)
	}
	att, err := binding.Parse(doc.Attestation)
	if err != nil {
		r.add("receipt-key", check.Fail, "the receipt document's attestation: %v", err)
		return r
	}
	quoteHash := sha256.Sum256(att.Quote)

	// 1. The receipt: AIR v1 layers 1 to 4.
	p := air.Policy{MaxAge: in.MaxAge, ExpectedNonce: in.Nonce, ExpectedPlatform: air.PlatformTDX, ExpectedAttDocHash: quoteHash[:]}
	c, err := air.Verify(in.Receipt, pub, p)
	if err != nil {
		r.add("receipt", check.Fail, "%v", err)
		return r
	}
	r.ReceiptID, r.IssuedAt, r.Issuer = air.UUID(c.CTI), time.Unix(int64(c.IssuedAt), 0).UTC(), c.Issuer
	r.Model, r.ModelVersion, r.ModelHash = c.ModelID, c.ModelVersion, hex.EncodeToString(c.ModelHash[:])
	r.Release, r.Sequence, r.SecurityMode = c.PolicyVersion, c.Sequence, c.SecurityMode
	nn := ""
	if in.Nonce != nil {
		nn = ", carries your AIR-Nonce"
	}
	r.add("receipt", check.Pass, "AIR v1 receipt %s: COSE_Sign1 Ed25519 signature valid (strict), claims well formed, issued %s by %s, sequence %d%s",
		r.ReceiptID, r.IssuedAt.Format(time.RFC3339), c.Issuer, c.Sequence, nn)

	// 2. Your bytes.
	hashCheck := func(name, what string, b []byte, want [32]byte) {
		switch got := sha256.Sum256(b); {
		case b == nil:
			r.add(name, NotGiven, "give the %s to tie the receipt to it", what)
		case got != want:
			r.add(name, check.Fail, "SHA-256 of the %s is %x, not the receipt's %s_hash %x: the receipt is for other bytes", what, got, name, want)
		default:
			r.add(name, check.Pass, "SHA-256 of the %s is the receipt's %s_hash %x", what, name, want)
		}
	}
	// 1b. The post-quantum countersignature over this exact receipt.
	switch {
	case pq != nil && in.PQ == nil:
		r.add("pq-signature", check.Fail, "this enclave countersigns every receipt with %s; give the countersignature (the AIR-Receipt-PQ header, or the \": air-receipt-pq\" line of a stream)", air.AlgNamePQ)
	case pq != nil:
		cs, err := Decode(in.PQ)
		if err == nil {
			err = air.VerifyCountersignature(cs, in.Receipt, pq)
		}
		if err != nil {
			r.add("pq-signature", check.Fail, "%v", err)
		} else {
			r.PostQuantum = air.AlgNamePQ
			r.add("pq-signature", check.Pass, "%s (FIPS 204) countersignature valid: an RFC 9338 COSE countersignature (alg -49, RFC 9964) over this receipt, its claims and its Ed25519 signature, by the %s key the enclave's quote binds", air.AlgNamePQ, air.AlgNamePQ)
		}
	case in.PQ != nil:
		r.add("pq-signature", check.Fail, "a post-quantum countersignature was given, but this enclave's document binds no %s key (format %s)", air.AlgNamePQ, doc.Format)
	}

	hashCheck("request", "request body you sent", in.Request, c.RequestHash)
	hashCheck("response", "answer you received", in.Response, c.ResponseHash)

	// 3. The keys: the enclave's quote binds them.
	what := "0x00 receipt key"
	if pq != nil {
		what = "0x00 Ed25519 key || ML-DSA-65 key"
	}
	if doc.KeyNonce != hex.EncodeToString(kn[:]) || att.Nonce != hex.EncodeToString(kn[:]) {
		r.add("receipt-key", check.Fail, "the attestation was not made for this receipt key: its nonce is not SHA-256(\"%s\" %s) = %x", label, what, kn)
		return r
	}
	r.add("receipt-key", check.Pass, "the enclave's quote (SHA-256 %x = attestation_doc_hash) was made with nonce SHA-256(\"%s\" %s) = %x…; the attest-v1 binding check below proves it",
		quoteHash, label, what, kn[:8])

	// 4. The measurements in the receipt are the quote's, byte for byte.
	if err := sameMeasurements(c.Measurements, att.Quote); err != nil {
		r.add("measurements", check.Fail, "%v", err)
		return r
	}
	r.add("measurements", check.Pass, "the receipt's MRTD and RTMR0-3 are the quote's, byte for byte")

	// 5. The enclave: the six checks of "vgain-attest check", on the
	// evidence that binds the receipt key, with the certificate the attested
	// broker issued for that enclave's TLS key.
	leaf, err := chain.IssuedLeaf(o.Store, att.SPKISHA256)
	if err != nil {
		r.add("enclave", check.Fail, "%v", err)
		return r
	}
	o.Answer, o.Nonce, o.Leaf, o.LeafFromLog = doc.Attestation, kn[:], leaf, true
	er := check.Run(ctx, o)
	r.Enclave = er
	r.Checks = append(r.Checks, er.Checks...)

	// 6. The model and the release: what the receipt says is what the
	// enclave's signed release mounts.
	switch {
	case er.Release != c.PolicyVersion:
		r.add("model", check.Fail, "the receipt says release %s, the enclave %s", c.PolicyVersion, er.Release)
	case len(er.ModelDisks) == 0:
		r.add("model", check.Skipped, "the release check did not pass, so the model disks are unknown")
	default:
		var main string
		for _, d := range er.ModelDisks {
			if d.Role == "main" {
				main = d.VerityRoot
			}
		}
		if main != r.ModelHash {
			r.add("model", check.Fail, "model_hash %s is not release %s's main model disk (dm-verity root %s)", r.ModelHash, er.Release, main)
		} else {
			r.add("model", check.Pass, "model_hash is release %s's main model disk (dm-verity root %s…, %s), which the enclave mounts read-only and verified", er.Release, trunc(main, 16), c.ModelVersion)
		}
	}
	return r
}

func (r *Result) verdict(allowEval bool) {
	r.Verdict = check.Pass
	for _, c := range r.Checks {
		switch c.Status {
		case check.Fail, check.Skipped:
			r.Verdict = check.Fail
			return
		case check.Waived:
			r.Verdict = check.Waived
		}
	}
	if r.Enclave == nil || r.Enclave.Verdict == check.Fail {
		r.Verdict = check.Fail
		return
	}
	if r.SecurityMode != air.ModeProduction {
		if !allowEval {
			r.add("mode", check.Fail, "security_mode is %q: a test enclave's receipt (accept it only with -allow-evaluation)", r.SecurityMode)
			r.Verdict = check.Fail
			return
		}
		r.add("mode", check.Waived, "security_mode is %q: a test enclave's receipt, accepted as a waiver", r.SecurityMode)
		r.Verdict = check.Waived
	}
}

// sameMeasurements compares the receipt's enclave_measurements with the
// quote's MRTD and RTMRs (TDX quote v4: 48-byte header, then the TD report
// body with MRTD at 136 and RTMR0 at 328).
func sameMeasurements(m air.Measurements, q []byte) error {
	const hdr, offMRTD, offRTMR0 = 48, 136, 328
	if len(q) < hdr+offRTMR0+4*48 {
		return errors.New("quote too short")
	}
	b := q[hdr:]
	want := [5][]byte{b[offMRTD : offMRTD+48]}
	for i := range 4 {
		want[i+1] = b[offRTMR0+48*i : offRTMR0+48*(i+1)]
	}
	names := []string{"MRTD", "RTMR0", "RTMR1", "RTMR2", "RTMR3"}
	for i, w := range want {
		if !bytes.Equal(m.PCR[i], w) {
			return fmt.Errorf("the receipt's %s (pcr%d) %x is not the quote's %x", names[i], i, m.PCR[i], w)
		}
	}
	return nil
}

// Decode reads a receipt or its countersignature as saved: raw CBOR (tag
// 18, 0xd2, or tag 19, 0xd3) or the header value (base64url).
func Decode(b []byte) ([]byte, error) {
	if len(b) > 0 && (b[0] == 0xd2 || b[0] == 0xd3) {
		return b, nil
	}
	return air.Decode(strings.TrimSpace(string(b)))
}

// The comment lines of a streamed answer: the attestation document (when
// asked for with AIR-Attestation: include, before the receipt, so
// response_hash covers it), the receipt, and its countersignature.
const (
	SSEMark    = ": air-receipt "
	SSEMarkPQ  = ": air-receipt-pq "
	SSEMarkDoc = ": air-attestation "
)

// Stream is a saved streamed answer, split at its receipt line.
type Stream struct {
	Receipt []byte // the receipt
	Before  []byte // every byte before the receipt line: what response_hash covers
	PQ      []byte // the countersignature; nil when the stream has none
	Doc     []byte // the attestation document; nil when not asked for
}

// SplitSSE reads a saved stream.
func SplitSSE(b []byte) (*Stream, error) {
	i := lineAt(b, SSEMark, 0)
	if i < 0 {
		return nil, fmt.Errorf("no \"%s\" line: was the whole stream saved?", strings.TrimSpace(SSEMark))
	}
	st := &Stream{Before: b[:i]}
	var err error
	if st.Receipt, err = air.Decode(strings.TrimSpace(string(restOfLine(b, i+len(SSEMark))))); err != nil {
		return nil, err
	}
	if j := lineAt(b, SSEMarkPQ, i); j >= 0 {
		if st.PQ, err = air.Decode(strings.TrimSpace(string(restOfLine(b, j+len(SSEMarkPQ))))); err != nil {
			return nil, fmt.Errorf("the \"%s\" line: %w", strings.TrimSpace(SSEMarkPQ), err)
		}
	}
	if j := lineAt(st.Before, SSEMarkDoc, 0); j >= 0 {
		st.Doc = restOfLine(st.Before, j+len(SSEMarkDoc))
	}
	return st, nil
}

// FromSSE splits a saved stream at its receipt line: the receipt, and the
// bytes before that line (what response_hash covers).
func FromSSE(b []byte) (receipt, before []byte, err error) {
	st, err := SplitSSE(b)
	if err != nil {
		return nil, nil, err
	}
	return st.Receipt, st.Before, nil
}

// lineAt is the index of the first line at or after from that starts with mark.
func lineAt(b []byte, mark string, from int) int {
	for i := from; ; {
		j := bytes.Index(b[i:], []byte(mark))
		if j < 0 {
			return -1
		}
		if i+j == 0 || b[i+j-1] == '\n' {
			return i + j
		}
		i += j + 1
	}
}

func restOfLine(b []byte, i int) []byte {
	line := b[i:]
	if j := bytes.IndexByte(line, '\n'); j >= 0 {
		line = line[:j]
	}
	return bytes.TrimSuffix(line, []byte("\r"))
}

// DocFromAnswer is the attestation document a single (JSON) answer carries
// in "air_attestation" when asked for with AIR-Attestation: include; nil
// when it has none.
func DocFromAnswer(b []byte) []byte {
	var a struct {
		Doc json.RawMessage `json:"air_attestation"`
	}
	if json.Unmarshal(b, &a) != nil || len(a.Doc) == 0 || string(a.Doc) == "null" {
		return nil
	}
	return a.Doc
}

// DocURL is where endpoint serves the Doc with this attestation_doc_hash.
func DocURL(endpoint string, docHash [32]byte) (string, error) {
	if !strings.Contains(endpoint, "://") {
		endpoint = "https://" + endpoint
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", fmt.Errorf("endpoint %q: give an https:// URL", endpoint)
	}
	u.Path, u.RawQuery = "/v1/air/attestation", "doc="+hex.EncodeToString(docHash[:])
	return u.String(), nil
}

// FetchDoc gets the Doc with this attestation_doc_hash from endpoint. The
// service serves an enclave's Doc for up to 7 days after the enclave stops,
// so keep the copy you fetch with the receipt.
func FetchDoc(ctx context.Context, hc *http.Client, endpoint string, docHash [32]byte) ([]byte, error) {
	u, err := DocURL(endpoint, docHash)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("%s: HTTP %d: %s (the service serves an enclave's document for up to 7 days after the enclave stops; use the copy you saved with the receipt)", req.URL.Host, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return b, nil
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
