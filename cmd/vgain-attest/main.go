// Command vgain-attest checks that a VGAIN Private Compute endpoint is the
// attested service it claims to be, before you send it anything.
//
//	vgain-attest check [flags] https://api.private.vgallant.ai
//	vgain-attest receipt verify [flags] receipt.txt
//	vgain-attest key new
//	vgain-attest version
//
// check sends a fresh random nonce to GET /v1/attestation over an ordinary
// HTTPS connection and checks the answer against that connection: the TLS
// key, the attest-v1 binding, the Intel TDX quote (go-tdx-guest, Intel PCS),
// the release (its manifest signed by the release CI job), the GPUs (NVIDIA
// NRAS) and the attestation log (Sigstore Rekor). See package check.
//
// receipt verify checks one answer's AIR v1 receipt (an attested inference
// receipt, draft-tsyrulnikov-rats-attested-inference-receipt): its
// signature and claims, that its key is bound into the enclave's quote,
// that the enclave passes the same six checks, and that the model it names
// is the one the enclave's release mounts. See receipt.go.
//
// Exit codes: 0 every check passed; 1 a check failed; 2 usage, or no answer
// could be had; 3 passed, but with a check you waived.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"

	"github.com/vgallant-ai/vgain-attest/internal/chain"
	"github.com/vgallant-ai/vgain-attest/internal/check"
	"github.com/vgallant-ai/vgain-attest/internal/manifest"
	"github.com/vgallant-ai/vgain-attest/internal/nras"
	"github.com/vgallant-ai/vgain-attest/internal/tdx"
)

// version is set at build time (-ldflags "-X main.version=…"); -manifest-repo overrides manifestRepo.
var (
	version      = "dev"
	manifestRepo = "https://github.com/vgallant-ai/vgain-private-compute" // whose release workflow signs release manifests
	defaultStore = "https://transparency.vgallant.ai"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "check":
		os.Exit(runCheck(os.Args[2:]))
	case "receipt":
		os.Exit(runReceipt(os.Args[2:]))
	case "key":
		if len(os.Args) == 3 && os.Args[2] == "new" {
			os.Exit(keyNew())
		}
	case "version", "-version", "--version":
		signer := "(none built in: pass -manifest-repo)"
		if manifestRepo != "" {
			s := manifest.GitHubSigner(manifestRepo)
			signer = fmt.Sprintf("%s (issuer %s, %s runner)", s.Identity, s.Issuer, s.RunnerEnvironment)
		}
		fmt.Printf("vgain-attest %s\nmanifest signer: %s\nevidence store: %s\n", version, signer, defaultStore)
		return
	}
	usage()
	os.Exit(2)
}

func usage() {
	fmt.Fprint(os.Stderr, `usage:
  vgain-attest check [flags] https://<endpoint>   check an endpoint before you use it
  vgain-attest receipt verify [flags] <receipt>  check the AIR receipt that came with an answer
  vgain-attest key new                           make an API key and the fingerprint to register
  vgain-attest version
Run "vgain-attest check -h" or "vgain-attest receipt verify -h" for the flags.
`)
}

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func runCheck(args []string) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	nonceHex := fs.String("nonce", "", "the nonce to send, 64 hex characters (default: 32 random bytes)")
	key := fs.String("key", os.Getenv("VGAIN_API_KEY"), "API key (default $VGAIN_API_KEY); optional, raises the attestation rate limit")
	tf := addTrustFlags(fs)
	pin := fs.String("release", "", "fail unless the endpoint runs this release")
	modelFP := fs.String("model-fingerprint", "", "fail unless the main model disk has this Modelwrap fingerprint (rebuild it yourself)")
	draftFP := fs.String("draft-fingerprint", "", "likewise for the draft model disk")
	evidence := fs.String("evidence", "", "check a saved answer (JSON) instead of asking the endpoint; needs -cert and -nonce")
	certFile := fs.String("cert", "", "with -evidence: the endpoint's certificate (PEM) the answer was taken with")
	save := fs.String("save", "", "save the answer and the certificate to <file>.json and <file>.pem")
	asJSON := fs.Bool("json", false, "print the result as JSON")
	timeout := fs.Duration("timeout", 3*time.Minute, "give up after this long")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: vgain-attest check [flags] https://<endpoint>")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	target := ""
	if fs.NArg() == 1 {
		target = fs.Arg(0)
	} else if *evidence == "" {
		fs.Usage()
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	nonce := make([]byte, 32)
	if *nonceHex != "" {
		b, err := hex.DecodeString(*nonceHex)
		if err != nil || len(b) != 32 {
			return usageErr("-nonce must be 64 hex characters")
		}
		nonce = b
	} else if *evidence != "" {
		return usageErr("-evidence needs the -nonce the answer was asked with")
	} else if _, err := rand.Read(nonce); err != nil {
		return usageErr("random nonce: %v", err)
	}

	var answer []byte
	var leaf *x509.Certificate
	var err error
	if *evidence != "" {
		if answer, err = os.ReadFile(*evidence); err != nil {
			return usageErr("%v", err)
		}
		if *certFile == "" {
			return usageErr("-evidence needs -cert, the certificate the answer was taken with")
		}
		if leaf, err = readCert(*certFile); err != nil {
			return usageErr("%v", err)
		}
	} else {
		if answer, leaf, err = fetch(ctx, target, nonce, *key); err != nil {
			fmt.Fprintf(os.Stderr, "vgain-attest: %v\n", err)
			return 2
		}
	}
	if *save != "" {
		if err := saveAnswer(*save, answer, leaf); err != nil {
			return usageErr("%v", err)
		}
	}

	o := check.Options{Target: target, Answer: answer, Nonce: nonce, Leaf: leaf,
		PinRelease: *pin, ModelFingerprint: *modelFP, DraftFingerprint: *draftFP,
		Getter: &tdx.Cache{}}
	if code := tf.apply(&o); code != 0 {
		return code
	}

	res := check.Run(ctx, o)
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else {
		print(res)
	}
	return res.Exit()
}

// trustFlags are what both check and receipt verify trust: the evidence
// store, who signs release manifests, Sigstore's root and NVIDIA's pins.
type trustFlags struct {
	store, releases, manRepo, manIDF, manIss, manRun, sigstoreRoot *string
	unsigned                                                       *bool
}

func addTrustFlags(fs *flag.FlagSet) *trustFlags {
	return &trustFlags{
		store:        fs.String("store", defaultStore, "the attestation log's evidence store: an https:// URL or a directory"),
		releases:     fs.String("releases", "", "where release manifests are read from (default: the evidence store)"),
		manRepo:      fs.String("manifest-repo", manifestRepo, "the public vgain-private-compute repository (https://github.com/vgallant-ai/vgain-private-compute): its release workflow on main, on a GitHub-hosted runner, signs release manifests"),
		manIDF:       fs.String("manifest-identity", "", "instead of -manifest-repo: the Sigstore certificate identity that signs release manifests"),
		manIss:       fs.String("manifest-issuer", manifest.GitHubIssuer, "with -manifest-identity: its OIDC issuer"),
		manRun:       fs.String("manifest-runner", manifest.GitHubHosted, "with -manifest-identity: the runner environment its certificate must name (empty: any)"),
		unsigned:     fs.Bool("allow-unsigned-manifests", false, "read release manifests without checking their signature (exit 3 at best)"),
		sigstoreRoot: fs.String("sigstore-root", "", "Sigstore trusted_root.json (default: from Sigstore's TUF repository)"),
	}
}

// apply fills the store, NRAS, Sigstore and manifest options. A non-zero
// return is the exit code of a usage error.
func (t *trustFlags) apply(o *check.Options) int {
	o.Store = chain.Open(*t.store)
	rr := o.Store
	if *t.releases != "" {
		rr = chain.Open(*t.releases)
	}
	pins, err := nras.Pinned()
	if err != nil {
		return usageErr("NVIDIA pins: %v", err)
	}
	o.NRAS = &nras.Client{HC: &http.Client{Timeout: 90 * time.Second}, Pins: pins}

	tr, err := sigstoreRoot(*t.sigstoreRoot)
	if err != nil {
		fmt.Fprintf(os.Stderr, "vgain-attest: Sigstore trusted root: %v\n", err)
	} else {
		o.Sigstore = tr
	}
	signer := manifest.Signer{Identity: *t.manIDF, Issuer: *t.manIss, RunnerEnvironment: *t.manRun}
	if *t.manIDF == "" && *t.manRepo != "" {
		signer = manifest.GitHubSigner(*t.manRepo)
	}
	switch {
	case *t.unsigned:
		o.Manifests = check.Unsigned{R: rr}
		o.Waiver = "-allow-unsigned-manifests"
	case signer.Identity == "":
		return usageErr("no release repository is built in: pass -manifest-repo (or -allow-unsigned-manifests to waive the manifest signature)")
	case tr != nil:
		v, err := manifest.NewVerifier(tr, signer)
		if err != nil {
			return usageErr("%v", err)
		}
		o.Manifests = check.Signed{R: rr, V: v}
	}
	return 0
}

func usageErr(f string, args ...any) int {
	fmt.Fprintf(os.Stderr, "vgain-attest: "+f+"\n", args...)
	return 2
}

// fetch asks the endpoint for evidence over one HTTPS connection (the
// system's trusted CAs check the certificate as for any HTTPS request) and
// returns the answer and that connection's certificate.
func fetch(ctx context.Context, target string, nonce []byte, key string) ([]byte, *x509.Certificate, error) {
	if !strings.Contains(target, "://") {
		target = "https://" + target
	}
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, nil, fmt.Errorf("endpoint %q: give an https:// URL", target)
	}
	u.Path, u.RawQuery = "/v1/attestation", "nonce="+hex.EncodeToString(nonce)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, nil, err
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	hc := &http.Client{Timeout: 90 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: true,
	}}
	for attempt := 0; ; attempt++ {
		resp, err := hc.Do(req)
		if err != nil {
			return nil, nil, err
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		if err != nil {
			return nil, nil, err
		}
		if resp.StatusCode == 429 && attempt < 3 {
			select {
			case <-time.After(3 * time.Second):
				continue
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			}
		}
		if resp.StatusCode != 200 {
			return nil, nil, fmt.Errorf("%s: HTTP %d: %s", u.Host, resp.StatusCode, strings.TrimSpace(string(body)))
		}
		if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
			return nil, nil, errors.New("no TLS certificate on the connection")
		}
		return body, resp.TLS.PeerCertificates[0], nil
	}
}

func readCert(p string) (*x509.Certificate, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s: no PEM certificate", p)
	}
	return x509.ParseCertificate(blk.Bytes)
}

func saveAnswer(p string, answer []byte, leaf *x509.Certificate) error {
	p = strings.TrimSuffix(p, ".json")
	if err := os.WriteFile(p+".json", answer, 0o644); err != nil {
		return err
	}
	return os.WriteFile(p+".pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}), 0o644)
}

// sigstoreRoot reads Sigstore's trusted root: from a file, or from the
// public Sigstore TUF repository (cached in the user cache directory).
func sigstoreRoot(file string) (root.TrustedMaterial, error) {
	if file != "" {
		return root.NewTrustedRootFromPath(file)
	}
	opts := tuf.DefaultOptions()
	if d, err := os.UserCacheDir(); err == nil {
		opts = opts.WithCachePath(filepath.Join(d, "vgain-attest", "tuf"))
	}
	c, err := tuf.New(opts)
	if err != nil {
		return nil, err
	}
	return root.GetTrustedRoot(c)
}

func print(r *check.Result) {
	if r.Target != "" {
		fmt.Printf("endpoint: %s\n", r.Target)
	}
	if r.Release != "" {
		fmt.Printf("replica:  slot %s, release %s, model %s\n", r.Slot, r.Release, r.Model)
	}
	fmt.Printf("nonce:    %s\n\n", r.Nonce)
	for _, c := range r.Checks {
		fmt.Printf("%-7s %-12s %s\n", c.Status, c.Name, c.Detail)
	}
	fmt.Println()
	switch r.Verdict {
	case check.Pass:
		fmt.Println("PASS: this endpoint is the attested service; its TLS key lives in the measured enclave.")
	case check.Waived:
		fmt.Println("PASS WITH WAIVER: everything checked passed, but a check was waived (see WAIVED above).")
	default:
		fmt.Println("FAIL: do not send this endpoint confidential data.")
	}
}

// keyNew makes an API key as the console's New Key page does: "sk-ci-" and
// 32 random bytes (base64url). You register only its SHA-256 fingerprint;
// the key itself never leaves your machine until you use it.
func keyNew() int {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		fmt.Fprintln(os.Stderr, "vgain-attest:", err)
		return 1
	}
	k := "sk-ci-" + base64.RawURLEncoding.EncodeToString(raw)
	fp := sha256.Sum256([]byte(k))
	fmt.Printf("key:         %s\nfingerprint: %s\nlabel:       %s\n\nPaste the fingerprint and the label into the console's New Key form.\nKeep the key secret: it is shown once and is not stored anywhere.\n", k, hex.EncodeToString(fp[:]), k[6:12])
	return 0
}
