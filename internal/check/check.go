// Package check runs vgain-attest's six checks on one replica's attestation
// answer:
//
//  1. tls-key: the answer names the TLS key of the connection it came over
//     (for a receipt, or in a browser: the log holds a certificate for it);
//  2. binding: the quote's REPORTDATA and the GPU evidence's nonce are the
//     attest-v1 digest of that key and our nonce (so the evidence is fresh
//     and belongs to this connection, not replayed from another server);
//  3. tdx-quote: Intel DCAP verification with go-tdx-guest (PCK chain to
//     Intel's root, TCB info, QE identity and revocation lists from Intel
//     PCS), and the TD is not in DEBUG mode;
//  4. release: the quote's measurements are those of the release the replica
//     names, in that release's manifest signed by the release CI job (and,
//     optionally, the release you pinned and the model disk you rebuilt);
//  5. gpu: NVIDIA's Remote Attestation Service affirms the GPU evidence,
//     its answer signed by a pinned NVIDIA key, for our digest;
//  6. transparency: the certificate was issued through the attested broker:
//     its issuance record and the broker's genesis record are in Sigstore's
//     Rekor log, the broker's own quote proves it runs a published broker
//     release, and that release's signed manifest accepts the replica's.
package check

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/google/go-tdx-guest/verify/trust"
	"github.com/sigstore/sigstore-go/pkg/root"

	"github.com/vgallant-ai/vgain-attest/internal/binding"
	"github.com/vgallant-ai/vgain-attest/internal/chain"
	"github.com/vgallant-ai/vgain-attest/internal/manifest"
	"github.com/vgallant-ai/vgain-attest/internal/nras"
	"github.com/vgallant-ai/vgain-attest/internal/tdx"
)

// Status is one check's outcome.
type Status string

const (
	Pass    Status = "PASS"
	Fail    Status = "FAIL"
	Waived  Status = "WAIVED"  // passed, but with a check you chose to skip
	Skipped Status = "SKIPPED" // could not run because an earlier check failed
)

// Item is one check.
type Item struct {
	Name   string `json:"name"`
	Status Status `json:"status"`
	Detail string `json:"detail"`
}

// Result is a whole run.
type Result struct {
	Target      string                 `json:"target,omitempty"`
	Nonce       string                 `json:"nonce"`
	Verdict     Status                 `json:"verdict"`
	Checks      []Item                 `json:"checks"`
	Release     string                 `json:"release,omitempty"`
	Slot        string                 `json:"slot,omitempty"`
	Model       string                 `json:"model,omitempty"`
	Measured    *tdx.Measured          `json:"measurements,omitempty"`
	ModelDisks  []manifest.ModelDisk   `json:"model_disks,omitempty"`
	Software    *manifest.SoftwareDisk `json:"software_disk,omitempty"`
	Certificate *Cert                  `json:"certificate,omitempty"`
	Broker      string                 `json:"broker,omitempty"`
	BrokerRel   string                 `json:"broker_release,omitempty"`
	TrusteeRel  string                 `json:"trustee_release,omitempty"`
	RekorIndex  int64                  `json:"rekor_log_index,omitempty"`
	At          time.Time              `json:"checked_at"`
}

// Cert describes the connection's certificate.
type Cert struct {
	Serial     string   `json:"serial"`
	SPKISHA256 string   `json:"spki_sha256"`
	Names      []string `json:"names"`
	NotAfter   string   `json:"not_after"`
}

// Exit is the process exit code: 0 PASS, 1 FAIL, 3 passed with a waiver.
func (r *Result) Exit() int {
	switch r.Verdict {
	case Pass:
		return 0
	case Waived:
		return 3
	}
	return 1
}

func (r *Result) add(name string, s Status, detail string, args ...any) {
	r.Checks = append(r.Checks, Item{Name: name, Status: s, Detail: fmt.Sprintf(detail, args...)})
}

// Manifests gives release manifests whose signature has been checked.
type Manifests interface {
	Get(release string) (*manifest.Predicate, error)
}

// Signed reads manifests from a store and checks each one's Sigstore bundle
// (releases/<release>.json.sigstore.json) by the release CI job's identity.
type Signed struct {
	R chain.Reader
	V *manifest.Verifier
}

func (s Signed) Get(release string) (*manifest.Predicate, error) {
	m, b, err := read(s.R, release)
	if err != nil {
		return nil, err
	}
	if b == nil {
		return nil, fmt.Errorf("release %s's manifest is not signed (no %s.json.sigstore.json)", release, release)
	}
	p, err := s.V.Verify(m, b)
	if err != nil {
		return nil, err
	}
	return named(p, release)
}

// Unsigned reads manifests without a signature check: a waiver, for before
// the release CI job signs them.
type Unsigned struct{ R chain.Reader }

func (u Unsigned) Get(release string) (*manifest.Predicate, error) {
	m, _, err := read(u.R, release)
	if err != nil {
		return nil, err
	}
	p, err := manifest.Parse(m)
	if err != nil {
		return nil, err
	}
	return named(p, release)
}

func read(r chain.Reader, release string) (m, b []byte, err error) {
	if !manifest.ReleaseName.MatchString(release) {
		return nil, nil, fmt.Errorf("release name %q", release)
	}
	p := "releases/" + release + ".json"
	if m, err = r.Get(p); err != nil {
		return nil, nil, fmt.Errorf("release %s has no published manifest: %w", release, err)
	}
	b, err = r.Get(p + ".sigstore.json")
	if errors.Is(err, os.ErrNotExist) {
		return m, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("release %s's manifest bundle: %w", release, err)
	}
	return m, b, nil
}

func named(p *manifest.Predicate, release string) (*manifest.Predicate, error) {
	if p.Release != release {
		return nil, fmt.Errorf("the manifest published as %s is release %s's", release, p.Release)
	}
	return p, nil
}

// Options is one run's input.
type Options struct {
	Target string
	Answer []byte            // the GET /v1/attestation body
	Nonce  []byte            // the nonce we sent (32 bytes)
	Leaf   *x509.Certificate // the certificate of the connection the answer came over
	// LeafFromLog: Leaf is not a connection's certificate but the one the
	// attestation log holds for the key the answer names (a receipt check, or
	// a browser, which cannot see its connection's certificate).
	LeafFromLog bool

	Store     chain.Reader // the attestation log's evidence store
	Manifests Manifests
	Waiver    string // non-empty: manifests are not signature-checked; why

	PinRelease       string // the replica must run this release
	ModelFingerprint string // the main model disk must have this Modelwrap fingerprint
	DraftFingerprint string // likewise the draft model disk

	Getter   trust.HTTPSGetter    // Intel PCS collateral (nil: go-tdx-guest's default)
	NRAS     *nras.Client         // NVIDIA's attestation service
	Sigstore root.TrustedMaterial // Sigstore's trusted root, for the log's records
	Now      func() time.Time
}

// Run runs the six checks.
func Run(ctx context.Context, o Options) *Result {
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	r := &Result{Target: o.Target, Nonce: hex.EncodeToString(o.Nonce), At: now().UTC()}
	defer r.verdict()
	if o.Leaf == nil || len(o.Nonce) != 32 {
		r.add("tls-key", Fail, "no TLS certificate or no 32-byte nonce to check against")
		return r
	}
	spki := sha256.Sum256(o.Leaf.RawSubjectPublicKeyInfo)
	spkiHex := hex.EncodeToString(spki[:])
	r.Certificate = &Cert{Serial: o.Leaf.SerialNumber.Text(16), SPKISHA256: spkiHex, Names: o.Leaf.DNSNames, NotAfter: o.Leaf.NotAfter.UTC().Format(time.RFC3339)}
	a, err := binding.Parse(o.Answer)
	if err != nil {
		r.add("tls-key", Fail, "%v", err)
		return r
	}
	r.Release, r.Slot, r.Model = a.Release.Name, a.Release.Slot, a.Release.Model

	// 1. The key.
	if a.SPKISHA256 != spkiHex {
		r.add("tls-key", Fail, "the answer is for TLS key %s, but this connection's certificate has key %s: the evidence is another server's", a.SPKISHA256, spkiHex)
	} else if o.LeafFromLog {
		r.add("tls-key", Pass, "the answer names TLS key SPKI SHA-256 %s, and the attestation log holds the certificate issued for it (%s, serial %s); this is the logged certificate, not one taken from a connection", spkiHex, strings.Join(o.Leaf.DNSNames, ", "), r.Certificate.Serial)
	} else {
		r.add("tls-key", Pass, "the answer names this connection's key: SPKI SHA-256 %s (certificate %s, serial %s)", spkiHex, strings.Join(o.Leaf.DNSNames, ", "), r.Certificate.Serial)
	}

	// 2. The binding.
	d, err := a.Check(spki, o.Nonce)
	dHex := hex.EncodeToString(d[:])
	if err != nil {
		r.add("binding", Fail, "%v", err)
	} else {
		gpu := "; no GPU evidence"
		if a.GPU != nil {
			gpu = "; the GPU evidence's nonce is the digest"
		}
		r.add("binding", Pass, "REPORTDATA = hex(SHA-256(\"attest-v1\" 0x00 SPKI-SHA-256 nonce)) = %s%s", dHex, gpu)
	}

	// 3. The quote.
	q, err := tdx.Verify(a.Quote, o.Getter, time.Time{})
	if err != nil {
		r.add("tdx-quote", Fail, "%v", err)
	} else {
		r.Measured = &q.Measured
		r.add("tdx-quote", Pass, "signed by a genuine Intel TDX platform: PCK chain to Intel's SGX root CA, TCB info, QE identity and revocation lists from Intel PCS (go-tdx-guest), up to date under TCB evaluation %d (floor %d); not DEBUG; MRTD %s… MRCONFIGID %s…", q.Evaluation.TCBInfo, tdx.MinTCBEvaluation, trunc(q.Measured.MRTD, 16), trunc(q.Measured.MRConfigID, 16))
	}

	// 4. The release.
	rel := r.release(o, a, q)

	// 5. The GPUs.
	switch {
	case a.GPU == nil:
		r.add("gpu", Fail, "the answer carries no GPU evidence (was gpu=0 sent?)")
	case o.NRAS == nil:
		r.add("gpu", Fail, "no NRAS client")
	default:
		g, err := o.NRAS.Appraise(ctx, a.GPU, dHex)
		if err != nil {
			r.add("gpu", Fail, "%v", err)
		} else {
			r.add("gpu", Pass, "NVIDIA NRAS affirms %d GPU(s) for nonce %s…: measurements match NVIDIA's reference values, secure boot on, debug off, certificate chains valid and not revoked (driver %s, VBIOS %s); NVIDIA's answer is signed by a pinned NVIDIA key", g.GPUs, trunc(dHex, 16), strings.Join(g.Drivers, ","), strings.Join(g.VBIOS, ","))
		}
	}

	// 6. The log.
	r.transparency(ctx, o, spkiHex, q, rel)
	return r
}

func (r *Result) release(o Options, a *binding.Answer, q *tdx.Verified) *manifest.Predicate {
	name := a.Release.Name
	if o.Manifests == nil {
		r.add("release", Fail, "no release manifests to compare with")
		return nil
	}
	p, err := o.Manifests.Get(name)
	switch {
	case err != nil:
		r.add("release", Fail, "the replica says it runs release %q: %v", name, err)
		return nil
	case p.Kind != "replica":
		r.add("release", Fail, "release %s is a %s, not a replica", name, p.Kind)
		return nil
	case q == nil:
		r.add("release", Skipped, "no verified quote to compare with release %s", name)
		return nil
	}
	if !p.Measures(q.Measured) {
		r.add("release", Fail, "the quote's measurements are not release %s's (%s)", name, diff(p.TD.Measured(), q.Measured))
		return nil
	}
	if p.TD.TDAttributes != q.TDAttributes {
		r.add("release", Fail, "the quote's TD attributes %s are not release %s's %s", q.TDAttributes, name, p.TD.TDAttributes)
		return nil
	}
	if o.PinRelease != "" && o.PinRelease != name {
		r.add("release", Fail, "the replica runs release %s, not %s, the release you pinned", name, o.PinRelease)
		return nil
	}
	for _, c := range []struct{ role, want string }{{"main", o.ModelFingerprint}, {"draft", o.DraftFingerprint}} {
		if c.want == "" {
			continue
		}
		d, ok := p.Disk(c.role)
		if !ok {
			r.add("release", Fail, "release %s mounts no %s model disk", name, c.role)
			return nil
		}
		if d.Fingerprint != c.want {
			r.add("release", Fail, "release %s's %s model disk has Modelwrap fingerprint %s, not %s: these are not the weights you rebuilt", name, c.role, d.Fingerprint, c.want)
			return nil
		}
	}
	r.ModelDisks = p.ModelDisks
	models := []string{}
	for _, d := range p.ModelDisks {
		models = append(models, d.Role+" "+trunc(d.Fingerprint, 16)+"…")
	}
	r.Software = p.Software
	software := ""
	if p.Software != nil {
		software = "; software disk: verity root " + trunc(p.Software.VerityRoot, 16) + "…"
	}
	st, how := Pass, "signed by the release CI job"
	if o.Waiver != "" {
		st, how = Waived, "manifest signature NOT checked: "+o.Waiver
	}
	pin := ""
	if o.PinRelease != "" {
		pin = ", as pinned"
	}
	if o.ModelFingerprint != "" || o.DraftFingerprint != "" {
		pin += ", model fingerprint(s) as given"
	}
	r.add("release", st, "measurements are release %s's%s (source %s; model disks: %s%s); %s", name, pin, short(p.Source.Commit), strings.Join(models, ", "), software, how)
	return p
}

func (r *Result) transparency(ctx context.Context, o Options, spkiHex string, q *tdx.Verified, rel *manifest.Predicate) {
	const name = "transparency"
	fail := func(f string, args ...any) { r.add(name, Fail, f, args...) }
	if o.Store == nil || o.Sigstore == nil {
		fail("no evidence store or Sigstore trusted root")
		return
	}
	ix, err := chain.ReadIndex(o.Store)
	if err != nil {
		fail("%v", err)
		return
	}
	leafSHA := chain.SHA256Hex(o.Leaf.Raw)
	var ie, ge *chain.Entry
	for i, e := range ix.Records {
		if e.Type == "issuance" && e.SPKISHA256 == spkiHex && e.LeafSHA256 == leafSHA {
			ie = &ix.Records[i]
		}
	}
	if ie == nil {
		fail("no issuance record for this certificate (serial %s) in the log: it was not issued through the attested broker", o.Leaf.SerialNumber.Text(16))
		return
	}
	for i, e := range ix.Records {
		if e.Type == "genesis" && e.StatementSHA256 == ie.Genesis {
			ge = &ix.Records[i]
		}
	}
	if ge == nil {
		fail("the issuance record names broker genesis %s, which is not in the log", ie.Genesis)
		return
	}
	genv, err := chain.Envelope(o.Store, ge.SHA256)
	if err != nil {
		fail("broker genesis: %v", err)
		return
	}
	gkey, err := chain.GenesisKey(genv)
	if err != nil {
		fail("broker genesis: %v", err)
		return
	}
	gat, gli, err := chain.Logged(o.Store, *ge, genv, gkey, o.Sigstore)
	if err != nil {
		fail("broker genesis record: %v", err)
		return
	}
	g, err := chain.CheckGenesis(ctx, genv, o.Store, o.Getter, gat)
	if err != nil {
		fail("broker genesis record (Rekor %d): %v", gli, err)
		return
	}
	ienv, err := chain.Envelope(o.Store, ie.SHA256)
	if err != nil {
		fail("issuance: %v", err)
		return
	}
	iat, ili, err := chain.Logged(o.Store, *ie, ienv, g.Key, o.Sigstore)
	if err != nil {
		fail("issuance record: %v", err)
		return
	}
	ci, err := chain.CheckIssuance(ctx, ienv, g, o.Store, o.Getter, iat)
	if err != nil {
		fail("issuance record (Rekor %d): %v", ili, err)
		return
	}
	if string(ci.Leaf.Raw) != string(o.Leaf.Raw) {
		fail("the logged certificate is not the one this connection used")
		return
	}
	if q != nil && ci.Measured != q.Measured {
		fail("the slot was certified with other measurements (%s) than it reports now", diff(ci.Measured, q.Measured))
		return
	}
	r.Broker, r.BrokerRel, r.RekorIndex = g.Pred.Broker, g.Pred.Release, ili
	bp, err := o.Manifests.Get(g.Pred.Release)
	if err != nil {
		fail("broker %s runs release %s: %v", g.Pred.Broker, g.Pred.Release, err)
		return
	}
	if bp.Kind != "broker" || !bp.Measures(g.Measured) {
		fail("broker %s's quote is not release %s's signed broker measurements", g.Pred.Broker, g.Pred.Release)
		return
	}
	acc, err := bp.AcceptedRelease(ci.Measured)
	if err != nil {
		fail("%v", err)
		return
	}
	if rel != nil && acc != rel.Release {
		fail("broker release %s accepts these measurements as release %s, but the replica says %s", g.Pred.Release, acc, rel.Release)
		return
	}
	// The second checker, Trustee, runs in its own enclave; the broker
	// attested it before both appraisals, and its release must be one the
	// broker's manifest accepts.
	var trel string
	for _, x := range []struct {
		what string
		m    *tdx.Measured
	}{{"genesis", g.Trustee}, {"issuance", ci.Trustee}} {
		if x.m == nil {
			fail("the %s record has no attested Trustee enclave", x.what)
			return
		}
		tr, err := bp.AcceptedTrusteeRelease(*x.m)
		if err != nil {
			fail("%s record: %v", x.what, err)
			return
		}
		tp, err := o.Manifests.Get(tr)
		if err != nil {
			fail("Trustee release %s: %v", tr, err)
			return
		}
		if tp.Kind != "trustee" || !tp.Measures(*x.m) {
			fail("the Trustee enclave of the %s record is not release %s's signed measurements", x.what, tr)
			return
		}
		if x.what == "issuance" {
			trel = tr
		}
	}
	r.TrusteeRel = trel
	st, how := Pass, ""
	if o.Waiver != "" {
		st, how = Waived, "; manifest signatures NOT checked: "+o.Waiver
	}
	r.add(name, st, "certificate %s logged in Rekor (index %d, %s) by broker %s, whose own quote (genesis, Rekor index %d) is broker release %s, which accepts replica release %s; second checker: Trustee enclave release %s%s",
		ie.Serial, ili, iat.UTC().Format(time.RFC3339), g.Pred.Broker, gli, g.Pred.Release, acc, trel, how)
}

func (r *Result) verdict() {
	r.Verdict = Pass
	for _, c := range r.Checks {
		switch c.Status {
		case Fail, Skipped:
			r.Verdict = Fail
			return
		case Waived:
			r.Verdict = Waived
		}
	}
	if len(r.Checks) < 6 {
		r.Verdict = Fail
	}
}

func diff(want, got tdx.Measured) string {
	var out []string
	add := func(n, w, g string) {
		if w != g {
			out = append(out, fmt.Sprintf("%s %s… vs %s…", n, trunc(w, 16), trunc(g, 16)))
		}
	}
	add("MRTD", want.MRTD, got.MRTD)
	add("MRCONFIGID", want.MRConfigID, got.MRConfigID)
	add("RTMR0", want.RTMR0, got.RTMR0)
	add("RTMR1", want.RTMR1, got.RTMR1)
	add("RTMR2", want.RTMR2, got.RTMR2)
	return strings.Join(out, "; ")
}

func short(s string) string { return trunc(s, 12) }

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
