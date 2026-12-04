package receipt

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/vgallant-ai/vgain-attest/internal/air"
	"github.com/vgallant-ai/vgain-attest/internal/binding"
	"github.com/vgallant-ai/vgain-attest/internal/chain"
	"github.com/vgallant-ai/vgain-attest/internal/check"
)

// fixture is a receipt and the document of the enclave that signed it. The
// quote is not a real one (the enclave checks need a live release), so these
// tests stop at the "enclave" step; everything before it is the receipt's.
type fixture struct {
	pub     ed25519.PublicKey
	iss     *air.Issuer
	quote   []byte
	doc     []byte
	req     []byte
	resp    []byte
	receipt []byte
	pq      []byte // the receipt's ML-DSA-65 countersignature (air-key-v2 only)
}

func newFixture(t *testing.T, mode string) *fixture { return build(t, mode, false) }

// newFixturePQ is an air-key-v2 enclave: both keys bound, every receipt
// countersigned with ML-DSA-65.
func newFixturePQ(t *testing.T) *fixture { return build(t, air.ModeProduction, true) }

func build(t *testing.T, mode string, withPQ bool) *fixture {
	t.Helper()
	pub, key, _ := ed25519.GenerateKey(nil)
	var pqKey *mldsa.PrivateKey
	if withPQ {
		pqKey, _ = mldsa.GenerateKey(mldsa.MLDSA65())
	}
	f := &fixture{pub: pub, req: []byte(`{"model":"m","messages":[]}`), resp: []byte(`{"choices":[]}`)}

	// A quote-shaped buffer with MRTD and RTMR0-3 at their TDX v4 offsets.
	f.quote = make([]byte, 48+584+4)
	var mr [5][]byte
	for i, off := range []int{136, 328, 376, 424, 472} {
		mr[i] = f.quote[48+off : 48+off+48]
		for j := range mr[i] {
			mr[i][j] = byte(i + 1)
		}
	}
	docHash := sha256.Sum256(f.quote)
	kn := air.KeyNonce(pub)
	if withPQ {
		kn = air.KeyNoncePQ(pub, pqKey.PublicKey())
	}
	ans, _ := json.Marshal(map[string]any{
		"format": binding.Label, "nonce": hex.EncodeToString(kn[:]), "spki_sha256": strings.Repeat("ab", 32),
		"evidence": map[string]any{
			"__cmwc_t": binding.CollectionType,
			"tdx":      []string{binding.MediaTDXQuote, base64.RawURLEncoding.EncodeToString(f.quote)},
		},
		"release": map[string]string{"name": "vpc-test-1"},
	})
	d := map[string]any{
		"format": air.KeyLabel, "receipt_key": hex.EncodeToString(pub), "key_nonce": hex.EncodeToString(kn[:]),
		"attestation_doc_hash": hex.EncodeToString(docHash[:]), "attestation": json.RawMessage(ans),
	}
	if withPQ {
		d["format"], d["receipt_key_pq_alg"] = air.KeyLabelPQ, air.AlgNamePQ
		d["receipt_key_pq"] = hex.EncodeToString(pqKey.PublicKey().Bytes())
	}
	f.doc, _ = json.Marshal(d)
	var err error
	f.iss, err = air.NewIssuer(key, air.Claims{
		Issuer: "api.example", ModelID: "m", ModelVersion: "1", ModelHash: [32]byte{7},
		AttestationDocHash: docHash, Measurements: air.TDX(mr[0], [4][]byte{mr[1], mr[2], mr[3], mr[4]}),
		PolicyVersion: "vpc-test-1", SecurityMode: mode,
	})
	if err != nil {
		t.Fatal(err)
	}
	if withPQ {
		f.iss.SetPQ(pqKey)
	}
	f.receipt, _, err = f.iss.Issue(air.Answer{RequestHash: sha256.Sum256(f.req), ResponseHash: sha256.Sum256(f.resp), Started: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if f.pq, err = f.iss.Countersign(f.receipt); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) check(t *testing.T, in Input) *Result {
	t.Helper()
	return Verify(context.Background(), in, check.Options{Store: chain.Dir(t.TempDir())})
}

func (f *fixture) verify(t *testing.T, receipt, doc, req, resp []byte) *Result {
	t.Helper()
	o := check.Options{Store: chain.Dir(t.TempDir())}
	return Verify(context.Background(), Input{Receipt: receipt, Doc: doc, Request: req, Response: resp}, o)
}

func status(r *Result, name string) check.Status {
	for _, c := range r.Checks {
		if c.Name == name {
			return c.Status
		}
	}
	return ""
}

func TestReceiptStepsBeforeTheEnclave(t *testing.T) {
	f := newFixture(t, air.ModeProduction)
	r := f.verify(t, f.receipt, f.doc, f.req, f.resp)
	for _, n := range []string{"receipt", "request", "response", "receipt-key", "measurements"} {
		if status(r, n) != check.Pass {
			t.Fatalf("%s: %s\n%+v", n, status(r, n), r.Checks)
		}
	}
	// No issuance record in an empty store: the enclave step fails, and so
	// does the whole receipt.
	if status(r, "enclave") != check.Fail || r.Verdict != check.Fail {
		t.Fatalf("%+v", r)
	}
	if r.Release != "vpc-test-1" || r.Sequence != 1 || r.ReceiptKey != hex.EncodeToString(f.pub) {
		t.Fatalf("%+v", r)
	}
}

func TestReceiptOtherBytesFail(t *testing.T) {
	f := newFixture(t, air.ModeProduction)
	r := f.verify(t, f.receipt, f.doc, f.req, []byte(`{"choices":["edited"]}`))
	if status(r, "response") != check.Fail || r.Verdict != check.Fail {
		t.Fatalf("%+v", r.Checks)
	}
	// Not given is informational, not a pass and not a failure.
	r = f.verify(t, f.receipt, f.doc, nil, nil)
	if status(r, "request") != NotGiven || status(r, "response") != NotGiven {
		t.Fatalf("%+v", r.Checks)
	}
}

func TestReceiptFromAnotherEnclaveFails(t *testing.T) {
	a, b := newFixture(t, air.ModeProduction), newFixture(t, air.ModeProduction)
	// b's document has another key: the signature does not verify.
	if r := a.verify(t, a.receipt, b.doc, nil, nil); status(r, "receipt") != check.Fail {
		t.Fatalf("%+v", r.Checks)
	}
	// a's key, but bound in a quote made with another nonce.
	var d map[string]json.RawMessage
	_ = json.Unmarshal(a.doc, &d)
	var att map[string]json.RawMessage
	_ = json.Unmarshal(d["attestation"], &att)
	att["nonce"], _ = json.Marshal(strings.Repeat("00", 32))
	d["attestation"], _ = json.Marshal(att)
	doc, _ := json.Marshal(d)
	if r := a.verify(t, a.receipt, doc, nil, nil); status(r, "receipt-key") != check.Fail {
		t.Fatalf("%+v", r.Checks)
	}
}

func TestReceiptMeasurementsMustBeTheQuotes(t *testing.T) {
	f := newFixture(t, air.ModeProduction)
	q := append([]byte{}, f.quote...)
	q[48+472] ^= 1 // RTMR3
	if err := sameMeasurements(air.TDX(q[48+136:48+184], [4][]byte{q[48+328 : 48+376], q[48+376 : 48+424], q[48+424 : 48+472], q[48+472 : 48+520]}), f.quote); err == nil || !strings.Contains(err.Error(), "RTMR3") {
		t.Fatal(err)
	}
}

func TestReceiptEvaluationNeedsTheFlag(t *testing.T) {
	r := &Result{SecurityMode: air.ModeEvaluation, Enclave: &check.Result{Verdict: check.Pass}}
	r.verdict(false)
	if r.Verdict != check.Fail {
		t.Fatal(r.Verdict)
	}
	r = &Result{SecurityMode: air.ModeEvaluation, Enclave: &check.Result{Verdict: check.Pass}}
	r.verdict(true)
	if r.Verdict != check.Waived {
		t.Fatal(r.Verdict)
	}
}

func TestFromSSE(t *testing.T) {
	f := newFixture(t, air.ModeProduction)
	body := "data: {\"a\":1}\n\ndata: {\"b\":2}\n\n"
	rc, before, err := FromSSE([]byte(body + ": air-receipt " + air.Encode(f.receipt) + "\n\ndata: [DONE]\n\n"))
	if err != nil || string(before) != body || string(rc) != string(f.receipt) {
		t.Fatalf("%v %q", err, before)
	}
	if _, _, err := FromSSE([]byte(body + "data: [DONE]\n\n")); err == nil {
		t.Fatal("a stream without a receipt line")
	}
}

func TestDecodeForms(t *testing.T) {
	f := newFixture(t, air.ModeProduction)
	for name, b := range map[string][]byte{"raw": f.receipt, "b64": []byte(air.Encode(f.receipt) + "\n")} {
		got, err := Decode(b)
		if err != nil || string(got) != string(f.receipt) {
			t.Fatal(name, err)
		}
	}
}

func TestDocURL(t *testing.T) {
	u, err := DocURL("api.example", [32]byte{1})
	if err != nil || u != "https://api.example/v1/air/attestation?doc=01"+strings.Repeat("00", 31) {
		t.Fatal(u, err)
	}
	if _, err := DocURL("http://api.example", [32]byte{}); err == nil {
		t.Fatal("plain http")
	}
}

func TestReceiptPostQuantum(t *testing.T) {
	f := newFixturePQ(t)
	r := f.check(t, Input{Receipt: f.receipt, PQ: f.pq, Doc: f.doc, Request: f.req, Response: f.resp})
	for _, n := range []string{"receipt", "pq-signature", "request", "response", "receipt-key", "measurements"} {
		if status(r, n) != check.Pass {
			t.Fatalf("%s: %s\n%+v", n, status(r, n), r.Checks)
		}
	}
	if r.PostQuantum != "ML-DSA-65" {
		t.Fatal(r.PostQuantum)
	}
	// The header value (base64url) works as well as the raw CBOR.
	if r := f.check(t, Input{Receipt: f.receipt, PQ: []byte(air.Encode(f.pq) + "\n"), Doc: f.doc}); status(r, "pq-signature") != check.Pass {
		t.Fatalf("%+v", r.Checks)
	}
	// Leaving the countersignature out is a failure, not a quieter pass:
	// otherwise stripping it would downgrade the receipt to Ed25519 alone.
	r = f.check(t, Input{Receipt: f.receipt, Doc: f.doc})
	if status(r, "pq-signature") != check.Fail || r.Verdict != check.Fail || r.PostQuantum != "" {
		t.Fatalf("%+v", r.Checks)
	}
	// Another receipt's countersignature.
	g := newFixturePQ(t)
	if r := f.check(t, Input{Receipt: f.receipt, PQ: g.pq, Doc: f.doc}); status(r, "pq-signature") != check.Fail {
		t.Fatalf("%+v", r.Checks)
	}
	// A document that swaps in another ML-DSA-65 key: the quote's nonce no
	// longer matches, and the countersignature does not verify under it.
	var d map[string]any
	_ = json.Unmarshal(f.doc, &d)
	other, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	d["receipt_key_pq"] = hex.EncodeToString(other.PublicKey().Bytes())
	doc, _ := json.Marshal(d)
	r = f.check(t, Input{Receipt: f.receipt, PQ: f.pq, Doc: doc})
	if status(r, "pq-signature") != check.Fail || status(r, "receipt-key") != check.Fail {
		t.Fatalf("%+v", r.Checks)
	}
	d["receipt_key_pq"] = "abcd"
	doc, _ = json.Marshal(d)
	if r := f.check(t, Input{Receipt: f.receipt, PQ: f.pq, Doc: doc}); status(r, "receipt-key") != check.Fail {
		t.Fatalf("%+v", r.Checks)
	}
}

func TestReceiptClassicalEnclave(t *testing.T) {
	f := newFixture(t, air.ModeProduction)
	if f.pq != nil {
		t.Fatal("an air-key-v1 enclave countersigned")
	}
	r := f.check(t, Input{Receipt: f.receipt, Doc: f.doc})
	if status(r, "pq-signature") != "" || status(r, "receipt-key") != check.Pass || r.PostQuantum != "" {
		t.Fatalf("%+v", r.Checks)
	}
	g := newFixturePQ(t)
	if r := f.check(t, Input{Receipt: f.receipt, PQ: g.pq, Doc: f.doc}); status(r, "pq-signature") != check.Fail {
		t.Fatalf("%+v", r.Checks)
	}
}

func TestSplitSSE(t *testing.T) {
	f := newFixturePQ(t)
	body := "data: {\"a\":1}\n\ndata: {\"b\":2}\n\n: air-attestation " + string(f.doc) + "\n\n"
	stream := body + ": air-receipt " + air.Encode(f.receipt) + "\n\n: air-receipt-pq " + air.Encode(f.pq) + "\n\ndata: [DONE]\n\n"
	st, err := SplitSSE([]byte(stream))
	if err != nil {
		t.Fatal(err)
	}
	if string(st.Before) != body || string(st.Receipt) != string(f.receipt) || string(st.PQ) != string(f.pq) || string(st.Doc) != string(f.doc) {
		t.Fatalf("%+v", st)
	}
	// Without the extras (an older enclave, or no AIR-Attestation header).
	st, err = SplitSSE([]byte("data: {}\n\n: air-receipt " + air.Encode(f.receipt) + "\n\ndata: [DONE]\n\n"))
	if err != nil || st.PQ != nil || st.Doc != nil || string(st.Before) != "data: {}\n\n" {
		t.Fatal(err, st)
	}
	// A receipt mark inside a line is not a receipt line.
	if _, err := SplitSSE([]byte("data: x: air-receipt " + air.Encode(f.receipt) + "\n\n")); err == nil {
		t.Fatal("mid-line mark")
	}
}

func TestDocFromAnswer(t *testing.T) {
	f := newFixturePQ(t)
	ans := []byte(`{"id":"c1","air_attestation":` + string(f.doc) + `,"choices":[]}`)
	if got := DocFromAnswer(ans); string(got) != string(f.doc) {
		t.Fatalf("%s", got)
	}
	if DocFromAnswer([]byte(`{"id":"c1","choices":[]}`)) != nil || DocFromAnswer([]byte(`data: x`)) != nil {
		t.Fatal("no document")
	}
}
