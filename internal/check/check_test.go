package check

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/testing/ca"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/sigstore/sigstore-go/pkg/verify"

	"github.com/vgallant-ai/vgain-attest/internal/chain"
	"github.com/vgallant-ai/vgain-attest/internal/manifest"
	"github.com/vgallant-ai/vgain-attest/internal/nras"
	"github.com/vgallant-ai/vgain-attest/internal/tdx"
)

// The live test needs, in $VGAIN_ATTEST_TESTDATA (default
// /tmp/vgain-attest-testdata): r00.json/.pem and r01.json/.pem, answers
// saved with `vgain-attest check -save`, and releases/<release>.json, the
// manifests the release CI job would sign; and the evidence store in
// $VGAIN_ATTEST_STORE (default https://transparency.vgallant.ai). It calls
// Intel PCS, NVIDIA NRAS and Sigstore's TUF repository.
const (
	ciIdentity = "https://github.com/vgallant-ai/vgain-private-compute/.github/workflows/release-manifests.yml@refs/heads/main"
	ciIssuer   = "https://token.actions.githubusercontent.com"
	replicaRel = "vpc-2026.12.03-6"
	brokerRel  = "vpcb-2026.12.03-7"
	trusteeRel = "vpct-2026.12.03-2"
	// oldRel is the replica release before replicaRel.
	oldRel = "vpc-2026.12.03-4"
)

type saved struct {
	answer []byte
	leaf   *x509.Certificate
	nonce  []byte
}

func load(t *testing.T, dir, slot string) saved {
	t.Helper()
	a, err := os.ReadFile(filepath.Join(dir, slot+".json"))
	if err != nil {
		t.Skipf("no saved answer: %v", err)
	}
	p, err := os.ReadFile(filepath.Join(dir, slot+".pem"))
	if err != nil {
		t.Skipf("no saved certificate: %v", err)
	}
	blk, _ := pem.Decode(p)
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	var n struct {
		Nonce string `json:"nonce"`
	}
	if err := json.Unmarshal(a, &n); err != nil {
		t.Fatal(err)
	}
	nonce, _ := hex.DecodeString(n.Nonce)
	return saved{a, leaf, nonce}
}

// virtual signs each manifest it reads with sigstore-go's virtual Sigstore
// as identity, then verifies it as Signed does (Fulcio identity, Rekor
// entry, observed time; the virtual Fulcio embeds no SCT).
type virtual struct {
	r        chain.Reader
	vs       *ca.VirtualSigstore
	v        *manifest.Verifier
	identity string
	replace  map[string][2]string // release → old, new text in its manifest
}

func (m virtual) Get(release string) (*manifest.Predicate, error) {
	b, _, err := read(m.r, release)
	if err != nil {
		return nil, err
	}
	if rp, ok := m.replace[release]; ok {
		b = bytes.Replace(b, []byte(rp[0]), []byte(rp[1]), 1)
	}
	e, err := m.vs.Sign(m.identity, ciIssuer, b)
	if err != nil {
		return nil, err
	}
	p, err := m.v.VerifyEntity(b, e)
	if err != nil {
		return nil, err
	}
	return named(p, release)
}

// noIssuance is a store whose index.json leaves out every issuance record.
type noIssuance struct{ chain.Reader }

func (s noIssuance) Get(p string) ([]byte, error) {
	b, err := s.Reader.Get(p)
	if err != nil || p != "index.json" {
		return b, err
	}
	var ix chain.Index
	if err := json.Unmarshal(b, &ix); err != nil {
		return nil, err
	}
	var keep []chain.Entry
	for _, e := range ix.Records {
		if e.Type != "issuance" {
			keep = append(keep, e)
		}
	}
	ix.Records = keep
	return json.Marshal(ix)
}

func TestReplicas(t *testing.T) {
	if testing.Short() {
		t.Skip("needs saved answers, the evidence store, Intel PCS, NVIDIA NRAS and Sigstore")
	}
	dir := os.Getenv("VGAIN_ATTEST_TESTDATA")
	if dir == "" {
		dir = "/tmp/vgain-attest-testdata"
	}
	where := os.Getenv("VGAIN_ATTEST_STORE")
	if where == "" {
		where = "https://transparency.vgallant.ai"
	}
	r00, r01 := load(t, dir, "r00"), load(t, dir, "r01")
	store := chain.Open(where)
	if _, err := chain.ReadIndex(store); err != nil {
		t.Skipf("evidence store: %v", err)
	}
	rels := chain.Dir(dir)
	tc, err := tuf.New(tuf.DefaultOptions().WithCachePath(filepath.Join(t.TempDir(), "tuf")))
	if err != nil {
		t.Skipf("Sigstore TUF: %v", err)
	}
	tr, err := root.GetTrustedRoot(tc)
	if err != nil {
		t.Skipf("Sigstore trusted root: %v", err)
	}
	vs, err := ca.NewVirtualSigstore()
	if err != nil {
		t.Fatal(err)
	}
	mv, err := manifest.NewVerifierWithOptions(vs, manifest.Signer{Identity: ciIdentity, Issuer: ciIssuer},
		verify.WithTransparencyLog(1), verify.WithObserverTimestamps(1))
	if err != nil {
		t.Fatal(err)
	}
	pins, err := nras.Pinned()
	if err != nil {
		t.Fatal(err)
	}
	getter := &tdx.Cache{}
	nc := &nras.Client{HC: &http.Client{Timeout: 90 * time.Second}, Pins: pins}
	signed := virtual{r: rels, vs: vs, v: mv, identity: ciIdentity}
	base := func(s saved) Options {
		return Options{Answer: s.answer, Nonce: s.nonce, Leaf: s.leaf, Store: store, Manifests: signed,
			Getter: getter, NRAS: nc, Sigstore: tr}
	}
	run := func(t *testing.T, o Options) *Result {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		return Run(ctx, o)
	}
	show := func(t *testing.T, r *Result) {
		for _, c := range r.Checks {
			t.Logf("%-7s %-12s %s", c.Status, c.Name, c.Detail)
		}
	}
	mainFP := func() string {
		var st struct {
			Predicate manifest.Predicate `json:"predicate"`
		}
		b, _ := rels.Get("releases/" + replicaRel + ".json")
		if err := json.Unmarshal(b, &st); err != nil {
			t.Fatal(err)
		}
		d, ok := st.Predicate.Disk("main")
		if !ok {
			t.Fatal("no main disk")
		}
		return d.Fingerprint
	}()

	// Both replicas pass every check, manifests signed by the CI identity.
	for name, s := range map[string]saved{"r00": r00, "r01": r01} {
		t.Run("pass "+name, func(t *testing.T) {
			o := base(s)
			o.PinRelease, o.ModelFingerprint = replicaRel, mainFP
			r := run(t, o)
			show(t, r)
			if r.Verdict != Pass || r.Exit() != 0 || len(r.Checks) != 6 {
				t.Fatalf("verdict %s, exit %d", r.Verdict, r.Exit())
			}
			if r.Release != replicaRel || r.BrokerRel != brokerRel || r.TrusteeRel != trusteeRel || r.Slot != name {
				t.Fatalf("release %s, broker release %s, Trustee release %s, slot %s", r.Release, r.BrokerRel, r.TrusteeRel, r.Slot)
			}
		})
	}
	t.Run("unsigned manifests are a waiver", func(t *testing.T) {
		o := base(r00)
		o.Manifests, o.Waiver = Unsigned{R: rels}, "test"
		r := run(t, o)
		if r.Verdict != Waived || r.Exit() != 3 {
			show(t, r)
			t.Fatalf("verdict %s, exit %d", r.Verdict, r.Exit())
		}
	})

	zeros := strings.Repeat("0", 96)
	rtmr2 := func(rel string) string {
		var st struct {
			Predicate manifest.Predicate `json:"predicate"`
		}
		b, _ := rels.Get("releases/" + rel + ".json")
		_ = json.Unmarshal(b, &st)
		return st.Predicate.TD.RTMR2
	}
	// The broker and Trustee enclaves boot the same guest kernel and command
	// line, so their RTMR2 match; MRCONFIGID (the initdata) tells them apart.
	mrConfigID := func(rel string) string {
		var st struct {
			Predicate manifest.Predicate `json:"predicate"`
		}
		b, _ := rels.Get("releases/" + rel + ".json")
		_ = json.Unmarshal(b, &st)
		return st.Predicate.TD.MRConfigID
	}
	other := make([]byte, 32)
	_, _ = rand.Read(other)
	flip := byte('0')
	if mainFP[len(mainFP)-1] == '0' {
		flip = '1'
	}
	changedFP := mainFP[:len(mainFP)-1] + string(flip)
	for _, c := range []struct {
		name  string
		mod   func(*Options)
		check string
		want  string
	}{
		// Each must fail: wrong nonce, swapped certificate, old release,
		// changed model fingerprint.
		{"wrong nonce", func(o *Options) { o.Nonce = other }, "binding", "not ours"},
		{"swapped certificate", func(o *Options) { o.Leaf = r01.leaf }, "tls-key", "another server's"},
		{"old release pinned", func(o *Options) { o.PinRelease = oldRel }, "release", "the release you pinned"},
		{"release manifest of other measurements", func(o *Options) {
			o.Manifests = virtual{r: rels, vs: vs, v: mv, identity: ciIdentity, replace: map[string][2]string{replicaRel: {`"rtmr_2": "` + rtmr2(replicaRel), `"rtmr_2": "` + zeros}}}
		}, "release", "not release " + replicaRel + "'s"},
		{"changed model fingerprint", func(o *Options) { o.ModelFingerprint = changedFP }, "release", "not the weights you rebuilt"},
		// The rest of the chain.
		{"manifest signed by another pipeline", func(o *Options) {
			o.Manifests = virtual{r: rels, vs: vs, v: mv, identity: "https://github.com/someone/fork/.github/workflows/release-manifests.yml@refs/heads/main"}
		}, "release", "manifest signature"},
		{"certificate not in the log", func(o *Options) { o.Store = noIssuance{store} }, "transparency", "not issued through the attested broker"},
		{"broker manifest does not accept the replica", func(o *Options) {
			o.Manifests = virtual{r: rels, vs: vs, v: mv, identity: ciIdentity, replace: map[string][2]string{brokerRel: {`"rtmr_2": "` + rtmr2(replicaRel), `"rtmr_2": "` + zeros}}}
		}, "transparency", "does not accept these measurements"},
		{"broker runs other measurements than its release", func(o *Options) {
			o.Manifests = virtual{r: rels, vs: vs, v: mv, identity: ciIdentity, replace: map[string][2]string{brokerRel: {`"rtmr_2": "` + rtmr2(brokerRel), `"rtmr_2": "` + zeros}}}
		}, "transparency", "signed broker measurements"},
		// The second checker's own enclave.
		{"Trustee manifest names other measurements", func(o *Options) {
			o.Manifests = virtual{r: rels, vs: vs, v: mv, identity: ciIdentity, replace: map[string][2]string{trusteeRel: {`"rtmr_2": "` + rtmr2(trusteeRel), `"rtmr_2": "` + zeros}}}
		}, "transparency", "is not release " + trusteeRel + "'s signed measurements"},
		{"broker manifest does not accept the Trustee enclave", func(o *Options) {
			o.Manifests = virtual{r: rels, vs: vs, v: mv, identity: ciIdentity, replace: map[string][2]string{brokerRel: {`"mr_config_id": "` + mrConfigID(trusteeRel), `"mr_config_id": "` + zeros}}}
		}, "transparency", "does not accept this Trustee enclave"},
	} {
		t.Run(c.name, func(t *testing.T) {
			o := base(r00)
			c.mod(&o)
			r := run(t, o)
			if r.Verdict != Fail || r.Exit() != 1 {
				show(t, r)
				t.Fatalf("verdict %s, exit %d, want FAIL", r.Verdict, r.Exit())
			}
			for _, it := range r.Checks {
				if it.Name == c.check {
					if it.Status != Fail || !strings.Contains(it.Detail, c.want) {
						show(t, r)
						t.Fatalf("%s: %s %q, want FAIL containing %q", c.check, it.Status, it.Detail, c.want)
					}
					t.Logf("%s FAIL: %s", c.check, it.Detail)
					return
				}
			}
			show(t, r)
			t.Fatalf("no %s check", c.check)
		})
	}
}
