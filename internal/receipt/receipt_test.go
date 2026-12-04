package receipt

import (
	"context"
	"crypto/ed25519"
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
}

func newFixture(t *testing.T, mode string) *fixture {
	t.Helper()
	pub, key, _ := ed25519.GenerateKey(nil)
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
	ans, _ := json.Marshal(map[string]any{
		"format": binding.Label, "nonce": hex.EncodeToString(kn[:]), "spki_sha256": strings.Repeat("ab", 32),
		"evidence": map[string]any{
			"__cmwc_t": binding.CollectionType,
			"tdx":      []string{binding.MediaTDXQuote, base64.RawURLEncoding.EncodeToString(f.quote)},
		},
		"release": map[string]string{"name": "vpc-test-1"},
	})
	f.doc, _ = json.Marshal(map[string]any{
		"format": air.KeyLabel, "receipt_key": hex.EncodeToString(pub), "key_nonce": hex.EncodeToString(kn[:]),
		"attestation_doc_hash": hex.EncodeToString(docHash[:]), "attestation": json.RawMessage(ans),
	})
	var err error
	f.iss, err = air.NewIssuer(key, air.Claims{
		Issuer: "api.example", ModelID: "m", ModelVersion: "1", ModelHash: [32]byte{7},
		AttestationDocHash: docHash, Measurements: air.TDX(mr[0], [4][]byte{mr[1], mr[2], mr[3], mr[4]}),
		PolicyVersion: "vpc-test-1", SecurityMode: mode,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.receipt, _, err = f.iss.Issue(air.Answer{RequestHash: sha256.Sum256(f.req), ResponseHash: sha256.Sum256(f.resp), Started: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	return f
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
