package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/vgallant-ai/vgain-attest/internal/air"
	"github.com/vgallant-ai/vgain-attest/internal/binding"
	"github.com/vgallant-ai/vgain-attest/internal/chain"
	"github.com/vgallant-ai/vgain-attest/internal/check"
	"github.com/vgallant-ai/vgain-attest/internal/tdx"
)

const defaultEndpoint = "https://api.private.vgallant.ai"

// NotGiven marks an optional check whose input was not supplied. It does
// not change the verdict.
const NotGiven check.Status = "NOT GIVEN"

// receiptDoc is GET /v1/air/attestation: an enclave's receipt key and the
// attest-v1 evidence whose nonce binds it.
type receiptDoc struct {
	Format             string          `json:"format"`
	Profile            string          `json:"profile"`
	ReceiptKey         string          `json:"receipt_key"`
	KeyNonce           string          `json:"key_nonce"`
	AttestationDocHash string          `json:"attestation_doc_hash"`
	Attestation        json.RawMessage `json:"attestation"`
}

// ReceiptResult is a whole receipt verification.
type ReceiptResult struct {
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
	Verdict       check.Status  `json:"verdict"`
	Checks        []check.Item  `json:"checks"`
	Enclave       *check.Result `json:"enclave,omitempty"`
	ReceiptSHA256 string        `json:"receipt_sha256"`
	At            time.Time     `json:"checked_at"`
}

func (r *ReceiptResult) add(name string, s check.Status, f string, a ...any) {
	r.Checks = append(r.Checks, check.Item{Name: name, Status: s, Detail: fmt.Sprintf(f, a...)})
}

func runReceipt(args []string) int {
	if len(args) == 0 || args[0] != "verify" {
		fmt.Fprintln(os.Stderr, "usage: vgain-attest receipt verify [flags] <receipt file, or - for stdin>")
		return 2
	}
	fs := flag.NewFlagSet("receipt verify", flag.ContinueOnError)
	reqFile := fs.String("request", "", "the request body you sent, as a file: checks request_hash")
	respFile := fs.String("response", "", "the answer body you received, as a file: checks response_hash")
	sseFile := fs.String("sse", "", "a saved streamed answer: the receipt is its \": air-receipt\" line, and response_hash is checked over every byte before that line")
	docFile := fs.String("doc", "", "the enclave's receipt document (GET /v1/air/attestation) as a file (default: fetch it from -endpoint)")
	endpoint := fs.String("endpoint", defaultEndpoint, "where to fetch the receipt document")
	saveDoc := fs.String("save-doc", "", "save the receipt document to this file; keep it with the receipt")
	nonceHex := fs.String("nonce", "", "the AIR-Nonce header you sent, as hex")
	maxAge := fs.Duration("max-age", 0, "fail if the receipt is older than this (default: no limit)")
	allowEval := fs.Bool("allow-evaluation", false, "accept a receipt from a test enclave (security_mode evaluation): exit 3 at best")
	pin := fs.String("release", "", "fail unless the enclave ran this release")
	tf := addTrustFlags(fs)
	asJSON := fs.Bool("json", false, "print the result as JSON")
	timeout := fs.Duration("timeout", 3*time.Minute, "give up after this long")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: vgain-attest receipt verify [flags] <receipt file, or - for stdin>\n\nThe receipt file holds the AIR-Receipt header value (base64url) or the raw receipt (CBOR).")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	// The receipt, and the answer bytes when a stream was saved whole.
	var receipt, response []byte
	var err error
	switch {
	case *sseFile != "":
		if fs.NArg() != 0 || *respFile != "" {
			return usageErr("-sse carries the receipt and the answer: give no receipt file and no -response")
		}
		if receipt, response, err = fromSSE(*sseFile); err != nil {
			return usageErr("%v", err)
		}
	case fs.NArg() == 1:
		if receipt, err = readReceipt(fs.Arg(0)); err != nil {
			return usageErr("%v", err)
		}
		if *respFile != "" {
			if response, err = os.ReadFile(*respFile); err != nil {
				return usageErr("%v", err)
			}
		}
	default:
		fs.Usage()
		return 2
	}
	var request, nonce []byte
	if *reqFile != "" {
		if request, err = os.ReadFile(*reqFile); err != nil {
			return usageErr("%v", err)
		}
	}
	if *nonceHex != "" {
		if nonce, err = hex.DecodeString(*nonceHex); err != nil || len(nonce) < 8 || len(nonce) > 64 {
			return usageErr("-nonce must be 8 to 64 bytes as hex")
		}
	}

	// Which enclave signed it: the receipt names its document by hash.
	peek, err := air.Inspect(receipt)
	if err != nil {
		res := &ReceiptResult{At: time.Now().UTC(), Verdict: check.Fail}
		res.add("receipt", check.Fail, "%v", err)
		return report(res, *asJSON)
	}
	var docRaw []byte
	if *docFile != "" {
		docRaw, err = os.ReadFile(*docFile)
	} else {
		docRaw, err = fetchDoc(ctx, *endpoint, peek.AttestationDocHash)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "vgain-attest: receipt document: %v\n", err)
		return 2
	}
	if *saveDoc != "" {
		if err := os.WriteFile(*saveDoc, docRaw, 0o644); err != nil {
			return usageErr("%v", err)
		}
	}

	o := check.Options{Getter: &tdx.Cache{}, PinRelease: *pin}
	if code := tf.apply(&o); code != 0 {
		return code
	}
	res := verifyReceipt(ctx, receipt, docRaw, request, response, nonce, *maxAge, *allowEval, o)
	return report(res, *asJSON)
}

// verifyReceipt checks the receipt (AIR v1, layers 1 to 4), that its key is
// the one the enclave's quote binds, that its measurements and model are
// the quote's and the release's, and then the enclave itself with check.Run.
func verifyReceipt(ctx context.Context, receipt, docRaw, request, response, nonce []byte, maxAge time.Duration, allowEval bool, o check.Options) *ReceiptResult {
	sum := sha256.Sum256(receipt)
	r := &ReceiptResult{At: time.Now().UTC(), ReceiptSHA256: hex.EncodeToString(sum[:])}
	defer r.verdict(allowEval)

	var doc receiptDoc
	if err := json.Unmarshal(docRaw, &doc); err != nil || doc.Format != air.KeyLabel {
		r.add("receipt-key", check.Fail, "the receipt document is not an %s document", air.KeyLabel)
		return r
	}
	pub, err := hex.DecodeString(doc.ReceiptKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		r.add("receipt-key", check.Fail, "the receipt document's receipt_key is not an Ed25519 public key")
		return r
	}
	r.ReceiptKey = doc.ReceiptKey
	att, err := binding.Parse(doc.Attestation)
	if err != nil {
		r.add("receipt-key", check.Fail, "the receipt document's attestation: %v", err)
		return r
	}
	quoteHash := sha256.Sum256(att.Quote)

	// 1. The receipt: AIR v1 layers 1 to 4.
	p := air.Policy{MaxAge: maxAge, ExpectedNonce: nonce, ExpectedPlatform: air.PlatformTDX, ExpectedAttDocHash: quoteHash[:]}
	c, err := air.Verify(receipt, pub, p)
	if err != nil {
		r.add("receipt", check.Fail, "%v", err)
		return r
	}
	r.ReceiptID, r.IssuedAt, r.Issuer = air.UUID(c.CTI), time.Unix(int64(c.IssuedAt), 0).UTC(), c.Issuer
	r.Model, r.ModelVersion, r.ModelHash = c.ModelID, c.ModelVersion, hex.EncodeToString(c.ModelHash[:])
	r.Release, r.Sequence, r.SecurityMode = c.PolicyVersion, c.Sequence, c.SecurityMode
	nn := ""
	if nonce != nil {
		nn = ", carries your AIR-Nonce"
	}
	r.add("receipt", check.Pass, "AIR v1 receipt %s: COSE_Sign1 Ed25519 signature valid (strict), claims well formed, issued %s by %s, sequence %d%s",
		r.ReceiptID, r.IssuedAt.Format(time.RFC3339), c.Issuer, c.Sequence, nn)

	// 2. Your bytes.
	hashCheck := func(name, what string, b []byte, want [32]byte) {
		switch got := sha256.Sum256(b); {
		case b == nil:
			r.add(name, NotGiven, "pass -%s with the %s to tie the receipt to it", name, what)
		case got != want:
			r.add(name, check.Fail, "SHA-256 of the %s is %x, not the receipt's %s_hash %x: the receipt is for other bytes", what, got, name, want)
		default:
			r.add(name, check.Pass, "SHA-256 of the %s is the receipt's %s_hash %x", what, name, want)
		}
	}
	hashCheck("request", "request body you sent", request, c.RequestHash)
	hashCheck("response", "answer you received", response, c.ResponseHash)

	// 3. The key: the enclave's quote binds it.
	kn := air.KeyNonce(pub)
	switch {
	case doc.KeyNonce != hex.EncodeToString(kn[:]) || att.Nonce != hex.EncodeToString(kn[:]):
		r.add("receipt-key", check.Fail, "the attestation was not made for this receipt key: its nonce is not SHA-256(\"%s\" 0x00 key) = %x", air.KeyLabel, kn)
		return r
	}
	r.add("receipt-key", check.Pass, "the enclave's quote (SHA-256 %x = attestation_doc_hash) was made with nonce SHA-256(\"%s\" 0x00 receipt key) = %x…; the attest-v1 binding check below proves it",
		quoteHash, air.KeyLabel, kn[:8])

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
	o.Answer, o.Nonce, o.Leaf = doc.Attestation, kn[:], leaf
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

func (r *ReceiptResult) verdict(allowEval bool) {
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
			r.add("mode", check.Fail, "security_mode is %q: a test enclave's receipt (pass -allow-evaluation to accept it)", r.SecurityMode)
			r.Verdict = check.Fail
			return
		}
		r.add("mode", check.Waived, "security_mode is %q: a test enclave's receipt, accepted by -allow-evaluation", r.SecurityMode)
		r.Verdict = check.Waived
	}
}

func report(r *ReceiptResult, asJSON bool) int {
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(r)
	} else {
		if r.ReceiptID != "" {
			fmt.Printf("receipt:  %s (issued %s, sequence %d)\n", r.ReceiptID, r.IssuedAt.Format(time.RFC3339), r.Sequence)
			fmt.Printf("model:    %s, %s\n", r.Model, r.ModelVersion)
			fmt.Printf("enclave:  %s, release %s, %s mode\n\n", r.Issuer, r.Release, r.SecurityMode)
		}
		for _, c := range r.Checks {
			fmt.Printf("%-9s %-12s %s\n", c.Status, c.Name, c.Detail)
		}
		fmt.Println()
		switch r.Verdict {
		case check.Pass:
			fmt.Println("PASS: this answer came from the named model in the attested enclave, and the receipt was signed there.")
		case check.Waived:
			fmt.Println("PASS WITH WAIVER: everything checked passed, but a check was waived (see WAIVED above).")
		default:
			fmt.Println("FAIL: this receipt does not prove what it claims.")
		}
	}
	switch r.Verdict {
	case check.Pass:
		return 0
	case check.Waived:
		return 3
	}
	return 1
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

func readReceipt(p string) ([]byte, error) {
	var b []byte
	var err error
	if p == "-" {
		b, err = io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	} else {
		b, err = os.ReadFile(p)
	}
	if err != nil {
		return nil, err
	}
	if len(b) > 0 && b[0] == 0xd2 {
		return b, nil // raw CBOR
	}
	return air.Decode(strings.TrimSpace(string(b)))
}

// fromSSE splits a saved stream at its receipt line.
func fromSSE(p string) (receipt, before []byte, err error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, nil, err
	}
	const mark = ": air-receipt "
	i := bytes.Index(b, []byte(mark))
	if i < 0 || (i > 0 && b[i-1] != '\n') {
		return nil, nil, fmt.Errorf("%s: no \"%s\" line: was the whole stream saved?", p, strings.TrimSpace(mark))
	}
	line := b[i+len(mark):]
	if j := bytes.IndexByte(line, '\n'); j >= 0 {
		line = line[:j]
	}
	receipt, err = air.Decode(strings.TrimSpace(string(line)))
	return receipt, b[:i], err
}

func fetchDoc(ctx context.Context, endpoint string, docHash [32]byte) ([]byte, error) {
	if !strings.Contains(endpoint, "://") {
		endpoint = "https://" + endpoint
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("endpoint %q: give an https:// URL", endpoint)
	}
	u.Path, u.RawQuery = "/v1/air/attestation", "doc="+hex.EncodeToString(docHash[:])
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := (&http.Client{Timeout: 60 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("%s: HTTP %d: %s (the service serves an enclave's document for up to 7 days after the enclave stops; use the copy you saved with -save-doc)", u.Host, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return b, nil
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
