//go:build js && wasm

// Command vgain-attest-web is vgain-attest's checks compiled to WebAssembly
// for the browser verifier in web/site. It runs the same code as the
// command-line tool (packages check and receipt) and sets one global:
//
//	vgainAttest.check({endpoint, release})          → Promise<string> (JSON)
//	vgainAttest.receipt({receipt | sse, request, response, doc, nonce,
//	                     allowEvaluation, endpoint}) → Promise<string> (JSON)
//	vgainAttest.version                              the source commit
//
// Byte inputs (receipt, sse, request, response, doc) are a Uint8Array or a
// string. Every call may also name relay and store to use other ones.
//
// Two things differ from the command-line tool, and the page says so:
//
//   - A browser does not show a page which certificate its connection used,
//     so the TLS key step uses the certificate the attestation log holds for
//     the key the answer names (check.Options.LeafFromLog).
//   - Intel PCS and NVIDIA NRAS do not accept requests from web pages, so
//     those requests go through a relay that forwards them unchanged
//     (web/relay). The answers are checked here as in the tool, against
//     Intel's root and NVIDIA's pinned keys, so the relay is not trusted.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"syscall/js"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/theupdateframework/go-tuf/v2/metadata"

	"github.com/vgallant-ai/vgain-attest/internal/air"
	"github.com/vgallant-ai/vgain-attest/internal/binding"
	"github.com/vgallant-ai/vgain-attest/internal/chain"
	"github.com/vgallant-ai/vgain-attest/internal/check"
	"github.com/vgallant-ai/vgain-attest/internal/manifest"
	"github.com/vgallant-ai/vgain-attest/internal/nras"
	"github.com/vgallant-ai/vgain-attest/internal/receipt"
	"github.com/vgallant-ai/vgain-attest/internal/tdx"
)

// version is set at build time (-ldflags "-X main.version=<commit>").
var version = "dev"

const (
	defaultEndpoint = "https://api.private.vgallant.ai"
	defaultStore    = "https://transparency.vgallant.ai"
	defaultRelay    = "https://vgallant.ai/attest-relay"
	manifestRepo    = "https://github.com/vgallant-ai/vgain-private-compute"
)

// relayed are the hosts whose requests go through the relay.
var relayed = []string{"api.trustedservices.intel.com", "certificates.trustedservices.intel.com", "nras.attestation.nvidia.com"}

var hc = &http.Client{Timeout: 90 * time.Second}

func main() {
	js.Global().Set("vgainAttest", js.ValueOf(map[string]any{
		"version": version,
		"check":   js.FuncOf(func(_ js.Value, a []js.Value) any { return promise(func() (any, error) { return runCheck(arg(a)) }) }),
		"receipt": js.FuncOf(func(_ js.Value, a []js.Value) any { return promise(func() (any, error) { return runReceipt(arg(a)) }) }),
	}))
	select {}
}

func arg(a []js.Value) js.Value {
	if len(a) == 0 {
		return js.Undefined()
	}
	return a[0]
}

// promise runs f on its own goroutine (it blocks on fetch) and settles a
// Promise with its JSON or its error.
func promise(f func() (any, error)) js.Value {
	var h js.Func
	h = js.FuncOf(func(_ js.Value, a []js.Value) any {
		resolve, reject := a[0], a[1]
		go func() {
			defer h.Release()
			v, err := f()
			if err != nil {
				reject.Invoke(js.Global().Get("Error").New(err.Error()))
				return
			}
			b, err := json.Marshal(v)
			if err != nil {
				reject.Invoke(js.Global().Get("Error").New(err.Error()))
				return
			}
			resolve.Invoke(string(b))
		}()
		return nil
	})
	return js.Global().Get("Promise").New(h)
}

func str(o js.Value, k string, def string) string {
	if o.Type() != js.TypeObject {
		return def
	}
	if v := o.Get(k); v.Type() == js.TypeString && v.String() != "" {
		return v.String()
	}
	return def
}

// raw reads a Uint8Array or a string; nil when absent.
func raw(o js.Value, k string) []byte {
	if o.Type() != js.TypeObject {
		return nil
	}
	v := o.Get(k)
	switch {
	case v.Type() == js.TypeString:
		return []byte(v.String())
	case v.InstanceOf(js.Global().Get("Uint8Array")):
		b := make([]byte, v.Get("length").Int())
		js.CopyBytesToGo(b, v)
		return b
	}
	return nil
}

// options are the trust settings, as the tool's defaults, with Intel and
// NVIDIA through the relay.
func options(o js.Value) (check.Options, error) {
	relay := strings.TrimSuffix(str(o, "relay", defaultRelay), "/")
	if u, err := url.Parse(relay); err != nil || u.Scheme != "https" || u.Host == "" {
		return check.Options{}, fmt.Errorf("relay %q: give an https:// URL", relay)
	}
	// One Intel cache per call: a check verifies three quotes on the same
	// platform (the replica's, and the broker's and the slot's in the log).
	opt := check.Options{Getter: &tdx.Cache{Inner: relayGetter{relay}}, Store: chain.HTTP{Base: str(o, "store", defaultStore), HC: hc}, PinRelease: str(o, "release", "")}
	pins, err := nras.Pinned()
	if err != nil {
		return opt, fmt.Errorf("NVIDIA pins: %w", err)
	}
	var gpu []string
	for _, u := range nras.GPUURLs {
		gpu = append(gpu, relayURL(relay, u))
	}
	opt.NRAS = &nras.Client{HC: hc, Pins: pins, GPUURLs: gpu}
	tr, err := sigstoreRoot()
	if err != nil {
		return opt, fmt.Errorf("Sigstore trusted root: %w", err)
	}
	opt.Sigstore = tr
	v, err := manifest.NewVerifier(tr, manifest.GitHubSigner(manifestRepo))
	if err != nil {
		return opt, err
	}
	opt.Manifests = check.Signed{R: opt.Store, V: v}
	return opt, nil
}

// CheckOut is vgainAttest.check's answer.
type CheckOut struct {
	Endpoint string          `json:"endpoint"`
	Result   *check.Result   `json:"result"`
	Answer   json.RawMessage `json:"answer"` // GET /v1/attestation, as received
	Version  string          `json:"version"`
}

func runCheck(o js.Value) (any, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	endpoint := str(o, "endpoint", defaultEndpoint)
	opt, err := options(o)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	answer, err := fetchAnswer(ctx, endpoint, nonce)
	if err != nil {
		return nil, err
	}
	a, err := binding.Parse(answer)
	if err != nil {
		return nil, fmt.Errorf("the answer: %w", err)
	}
	leaf, err := chain.IssuedLeaf(opt.Store, a.SPKISHA256)
	if err != nil {
		return nil, fmt.Errorf("the certificate for the answer's TLS key: %w", err)
	}
	opt.Target, opt.Answer, opt.Nonce, opt.Leaf, opt.LeafFromLog = endpoint, answer, nonce, leaf, true
	return CheckOut{Endpoint: endpoint, Result: check.Run(ctx, opt), Answer: answer, Version: version}, nil
}

// ReceiptOut is vgainAttest.receipt's answer.
type ReceiptOut struct {
	Result  *receipt.Result `json:"result"`
	Doc     json.RawMessage `json:"doc,omitempty"` // the receipt document checked against: keep it with the receipt
	Version string          `json:"version"`
}

func runReceipt(o js.Value) (any, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	in := receipt.Input{Request: raw(o, "request"), Doc: raw(o, "doc")}
	if o.Type() == js.TypeObject && o.Get("allowEvaluation").Truthy() {
		in.AllowEvaluation = true
	}
	var err error
	var inline []byte // the document the answer carries, if asked for
	if sse := raw(o, "sse"); sse != nil {
		st, err := receipt.SplitSSE(sse)
		if err != nil {
			return ReceiptOut{Result: receipt.Fail(err), Version: version}, nil
		}
		in.Receipt, in.Response, in.PQ, inline = st.Receipt, st.Before, st.PQ, st.Doc
	} else {
		if in.Receipt, err = receipt.Decode(raw(o, "receipt")); err != nil {
			return ReceiptOut{Result: receipt.Fail(err), Version: version}, nil
		}
		in.Response = raw(o, "response")
		inline = receipt.DocFromAnswer(in.Response)
	}
	if pq := raw(o, "pq"); len(bytes.TrimSpace(pq)) > 0 {
		in.PQ = pq
	}
	if in.Doc == nil {
		in.Doc = inline
	}
	if n := strings.TrimSpace(str(o, "nonce", "")); n != "" {
		if in.Nonce, err = hex.DecodeString(n); err != nil || len(in.Nonce) < 8 || len(in.Nonce) > 64 {
			return nil, errors.New("the AIR-Nonce must be 8 to 64 bytes as hex")
		}
	}
	peek, err := air.Inspect(in.Receipt)
	if err != nil {
		return ReceiptOut{Result: receipt.Fail(err), Version: version}, nil
	}
	if in.Doc == nil {
		if in.Doc, err = receipt.FetchDoc(ctx, hc, str(o, "endpoint", defaultEndpoint), peek.AttestationDocHash); err != nil {
			return nil, fmt.Errorf("receipt document: %w", err)
		}
	}
	opt, err := options(o)
	if err != nil {
		return nil, err
	}
	out := ReceiptOut{Result: receipt.Verify(ctx, in, opt), Version: version}
	if json.Valid(in.Doc) {
		out.Doc = in.Doc
	}
	return out, nil
}

func fetchAnswer(ctx context.Context, endpoint string, nonce []byte) ([]byte, error) {
	if !strings.Contains(endpoint, "://") {
		endpoint = "https://" + endpoint
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("endpoint %q: give an https:// URL", endpoint)
	}
	u.Path, u.RawQuery = "/v1/attestation", "nonce="+hex.EncodeToString(nonce)
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, err
		}
		resp, err := hc.Do(req)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", u.Host, err)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == 429 && attempt < 3 {
			select {
			case <-time.After(3 * time.Second):
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("%s: HTTP %d: %s", u.Host, resp.StatusCode, strings.TrimSpace(string(body)))
		}
		return body, nil
	}
}

// relayURL maps https://<relayed host>/<path> to <relay>/<host>/<path>.
func relayURL(relay, u string) string {
	for _, h := range relayed {
		if p, ok := strings.CutPrefix(u, "https://"+h+"/"); ok {
			return relay + "/" + h + "/" + p
		}
	}
	return u
}

// relayGetter fetches Intel PCS collateral through the relay. The relay
// passes Intel's issuer-chain headers on; go-tdx-guest checks them and the
// bodies against Intel's root, as in the command-line tool.
type relayGetter struct{ relay string }

func (g relayGetter) Get(u string) (map[string][]string, []byte, error) {
	resp, err := hc.Get(relayURL(g.relay, u))
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode != 200 {
		return nil, nil, fmt.Errorf("%s: HTTP %d", u, resp.StatusCode)
	}
	return resp.Header, b, nil
}

// sigstoreRoot reads Sigstore's trusted root from its public TUF repository,
// as the tool does, starting from the TUF root built into sigstore-go and
// keeping nothing on disk.
func sigstoreRoot() (root.TrustedMaterial, error) {
	opts := tuf.DefaultOptions()
	opts.DisableLocalCache = true
	opts.CachePath = ""
	opts.Fetcher = tufFetcher{}
	c, err := tuf.New(opts)
	if err != nil {
		return nil, err
	}
	return root.GetTrustedRoot(c)
}

// tufFetcher is go-tuf's fetcher without the User-Agent header, which a
// browser either drops or turns into a CORS preflight.
type tufFetcher struct{}

func (tufFetcher) DownloadFile(u string, max int64, _ time.Duration) ([]byte, error) {
	resp, err := hc.Get(u)
	if err != nil {
		return nil, &metadata.ErrDownload{Msg: err.Error()}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &metadata.ErrDownloadHTTP{StatusCode: resp.StatusCode, URL: u}
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, &metadata.ErrDownload{Msg: err.Error()}
	}
	if int64(len(b)) > max {
		return nil, &metadata.ErrDownloadLengthMismatch{Msg: fmt.Sprintf("%s is longer than %d bytes", u, max)}
	}
	return b, nil
}
