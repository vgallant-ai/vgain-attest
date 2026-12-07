# vgain-attest

`vgain-attest` checks that a VGAIN Private Compute endpoint is the attested
service it claims to be, before you send it anything, and checks the signed
receipt that comes with each answer. It talks to the endpoint
over an ordinary HTTPS connection, asks it for fresh evidence about that very
connection, and checks the evidence against Intel, NVIDIA and public
transparency logs. Nothing in the check depends on trusting VGAIN.

```
$ vgain-attest check https://api.private.vgallant.ai
endpoint: https://api.private.vgallant.ai
replica:  slot r00, release vpc-2026.12.07-1, model qwen4-35b-a3b
nonce:    8119b620…

PASS    tls-key      the answer names this connection's key: SPKI SHA-256 c31c06ba… (certificate api.private.vgallant.ai, r00.api.private.vgallant.ai, serial 644d9d20…)
PASS    binding      REPORTDATA = hex(SHA-256("attest-v1" 0x00 SPKI-SHA-256 nonce)) = 712baa66…; the GPU evidence's nonce is the digest
PASS    tdx-quote    signed by a genuine Intel TDX platform: PCK chain to Intel's SGX root CA, …; not DEBUG; MRTD 382d7bb6… MRCONFIGID 1e271d98…
PASS    release      measurements are release vpc-2026.12.07-1's (source 788cb60ed22c; model disks: main e3cb134c…; software disk: verity root 0cd5ebd6…); signed by the release CI job
PASS    gpu          NVIDIA NRAS affirms 1 GPU(s) for nonce 712baa66…: measurements match NVIDIA's reference values, …
PASS    transparency certificate 644d9d20… logged in Rekor (index 4285540489, …) by broker b1, whose own quote … is broker release vpcb-2026.12.07-1, which accepts replica release vpc-2026.12.07-1; …

PASS: this endpoint is the attested service; its TLS key lives in the measured enclave.
```

You do not need this tool to check the service: every step can be done with
`curl`, `openssl`, `sha256sum`, Google's `go-tdx-guest` and `cosign`. See
"Verify Without Our Tool" in the documentation. This tool does the same steps
in one command.

## Install

```
go install github.com/vgallant-ai/vgain-attest/cmd/vgain-attest@latest
```

or build a tagged release yourself:

```
git clone https://github.com/vgallant-ai/vgain-attest && cd vgain-attest
git checkout <tag>
CGO_ENABLED=0 go build -trimpath -ldflags "-buildid= -X main.version=<tag>" ./cmd/vgain-attest
sha256sum vgain-attest
```

Go 1.27.4 or later: older releases lack fixes to Go's HTTPS and certificate
code that this tool relies on (with Go's default `GOTOOLCHAIN=auto`, an older
`go` fetches 1.27.4 itself). The build is reproducible: the same tag, Go version and
flags give the same bytes. Each tag's message gives the SHA-256 of that build
with the Go version it names, so you can compare yours with ours.

## What it checks

`vgain-attest check` sends a random 32-byte nonce to `GET /v1/attestation`
and checks the answer against the connection it came over:

| Check | What passes |
|---|---|
| `tls-key` | The answer names the SHA-256 of the TLS certificate key this connection used. |
| `binding` | The TDX quote's REPORTDATA is the 64 hex characters of `SHA-256("attest-v1" ‖ 0x00 ‖ SHA-256(SPKI) ‖ nonce)`, and the GPU evidence was made for the same digest. The evidence is fresh, and it is about this connection's key, which only the enclave holds. |
| `tdx-quote` | Google's `go-tdx-guest` verifies the quote: the PCK certificate chain to Intel's SGX root CA, the TCB info, the QE identity and Intel's revocation lists, from Intel's Provisioning Certification Service. The platform must be up to date under Intel's TCB evaluation 21 (Intel's TCB recovery of February 2026) or newer: when Intel's default data is older, the tool asks Intel for evaluation 21. The TD is not in DEBUG mode. |
| `release` | The quote's MRTD, MRCONFIGID and RTMR0-2 are those of the release the endpoint names, as its release manifest states. The manifest is signed with Sigstore by the release CI job, and the signature is in Sigstore's public Rekor log. Optionally: the release you pinned (`-release`), and the model disk you rebuilt yourself (`-model-fingerprint`). From release vpc-2026.12.06-1 on, the result also names the software disk: CUDA, the Python packages and vLLM, mounted read-only at /usr/local and checked against the dm-verity root in the measured policy. |
| `gpu` | NVIDIA's Remote Attestation Service affirms the GPU evidence for our digest: GPU measurements match NVIDIA's reference values, secure boot is on, debug is off, and the certificate chains are valid and not revoked. NVIDIA's answer is signed by a key that chains to a pinned NVIDIA certificate. |
| `transparency` | The certificate was issued through the attested broker. Its issuance record and the broker's genesis record are in Sigstore's Rekor log. The broker's own quote proves it runs a published broker release. That release's signed manifest accepts the endpoint's release. |

Exit codes: `0` every check passed; `1` a check failed; `2` usage error, or
no answer could be had; `3` passed, but a check was waived (see below).

## Answer Receipts

Every successful answer from the service carries an AIR v1 receipt (the
Attested Inference Receipt of the Internet-Draft
draft-tsyrulnikov-rats-attested-inference-receipt): a COSE_Sign1, signed
in the enclave, naming the model, the release, the enclave's measurements
and the SHA-256 of the exact request and answer bytes. Next to it comes a
post-quantum signature of the same receipt: ML-DSA-65 (FIPS 204), as a COSE
countersignature (RFC 9338, alg -49 of RFC 9964), in the `AIR-Receipt-PQ`
header or the stream's `: air-receipt-pq` line. `vgain-attest receipt
verify` checks both:

```
$ vgain-attest receipt verify -request request.json -response answer.json -pq receipt-pq.txt -save-doc receipt-doc.json receipt.txt
receipt:  71c12fb8-1c0c-4ac2-82c7-04f3aad527cd (issued 2026-12-07T03:58:31Z, sequence 46)
model:    qwen4-35b-a3b, Qwen/Qwen4-35B-A3B@849378c8…
enclave:  api.private.vgallant.ai, release vpc-2026.12.07-1, production mode
signed:   Ed25519; post-quantum: ML-DSA-65 (checked)

PASS      receipt      AIR v1 receipt 71c12fb8-…: COSE_Sign1 Ed25519 signature valid (strict), claims well formed, issued 2026-12-07T03:58:31Z by api.private.vgallant.ai, sequence 46
PASS      pq-signature ML-DSA-65 (FIPS 204) countersignature valid: an RFC 9338 COSE countersignature (alg -49, RFC 9964) over this receipt, its claims and its Ed25519 signature, by the ML-DSA-65 key the enclave's quote binds
PASS      request      SHA-256 of the request body you sent is the receipt's request_hash ed769935…
PASS      response     SHA-256 of the answer you received is the receipt's response_hash 2144be07…
PASS      receipt-key  the enclave's quote (SHA-256 9cdaabee… = attestation_doc_hash) was made with nonce SHA-256("air-key-v2" 0x00 Ed25519 key || ML-DSA-65 key) = ae9325e3…; the attest-v1 binding check below proves it
PASS      measurements the receipt's MRTD and RTMR0-3 are the quote's, byte for byte
PASS      tls-key      the answer names TLS key SPKI SHA-256 c31c06ba…, and the attestation log holds the certificate issued for it (…, serial 644d9d20…); this is the logged certificate, not one taken from a connection
PASS      binding      REPORTDATA = hex(SHA-256("attest-v1" 0x00 SPKI-SHA-256 nonce)) = 687eb097…; the GPU evidence's nonce is the digest
PASS      tdx-quote    signed by a genuine Intel TDX platform: PCK chain to Intel's SGX root CA, …; not DEBUG; MRTD 382d7bb6… MRCONFIGID 1e271d98…
PASS      release      measurements are release vpc-2026.12.07-1's (source 788cb60ed22c; …); signed by the release CI job
PASS      gpu          NVIDIA NRAS affirms 1 GPU(s) for nonce 687eb097…: measurements match NVIDIA's reference values, …
PASS      transparency certificate 644d9d20… logged in Rekor (index 4285540489, …) by broker b1, whose own quote … is broker release vpcb-2026.12.07-1, which accepts replica release vpc-2026.12.07-1; …
PASS      model        model_hash is release vpc-2026.12.07-1's main model disk (dm-verity root e3cb134c…, Qwen/Qwen4-35B-A3B@849378c8…), which the enclave mounts read-only and verified

PASS: this answer came from the named model in the attested enclave, and the receipt was signed there.
```

The receipt names its enclave by `attestation_doc_hash`, the SHA-256 of the
TDX quote that binds the receipt keys (attest-v1 nonce
`SHA-256("air-key-v2" ‖ 0x00 ‖ Ed25519 key ‖ ML-DSA-65 key)`; enclaves up to
release vpc-2026.12.04-3 have no ML-DSA-65 key and use
`SHA-256("air-key-v1" ‖ 0x00 ‖ Ed25519 key)`). The tool takes that
enclave's document from `-doc`, else from the answer (sent with
`AIR-Attestation: include`), else from `GET /v1/air/attestation?doc=<hash>`,
finds the certificate the attested broker issued for the enclave's TLS key
in the evidence store, and runs the six checks above on that quote. So a
receipt can be checked long after the answer, with no connection to the
enclave that signed it.

When the document binds an ML-DSA-65 key, `pq-signature` must pass: a
receipt given without its countersignature fails, so stripping the
post-quantum signature cannot downgrade a receipt to Ed25519 alone.

```
-request <file>     the request body you sent: checks request_hash
-response <file>    the answer body you received: checks response_hash
-sse <file>         a saved stream: the receipts are its ": air-receipt" and ": air-receipt-pq" lines, the answer every byte before the first
-pq <file>          the ML-DSA-65 countersignature (the AIR-Receipt-PQ header value)
-doc <file>         the enclave's receipt document, saved before (default: the answer's, else fetch it from -endpoint)
-endpoint <url>     where to fetch the document (default https://api.private.vgallant.ai)
-save-doc <file>    save the document; keep it with your receipts
-nonce <hex>        require the AIR-Nonce you sent
-max-age <d>        refuse receipts older than this
-allow-evaluation   accept a test enclave's receipt (exit 3 at best)
-release <name>     fail unless the enclave ran this release
```

plus the trust flags of `check` (`-store`, `-manifest-repo`, `-sigstore-root`,
…). Without `-request` and `-response` those two show `NOT GIVEN`, and the
rest still runs. How to get receipts, what to keep, and what a receipt does
not prove:
[RECEIPTS.md](https://github.com/vgallant-ai/vgain-private-compute/blob/main/docs/RECEIPTS.md).

AIR is an individual Internet-Draft, not an IETF standard, and its Ed25519
signature is not post-quantum; that is why the ML-DSA-65 countersignature
exists. It protects the receipt, but the Intel and NVIDIA signatures behind
the attestation are still classical. The Intel check uses Intel's collateral
as published on the day you check, so check each receipt when you get it and
keep the `-json` result.

## In Your Browser

[vgallant-ai.github.io/vgain-attest](https://vgallant-ai.github.io/vgain-attest/)
runs the same checks in a web page: `check` on the live service, and
`receipt verify` on a receipt and post-quantum signature you paste, or a
saved stream (with the request and answer files, if you have them). The checks are this repository's Go code compiled to
WebAssembly (`cmd/vgain-attest-web`); the page only loads it and shows the
results: verdict first, then each step in plain words, then the raw evidence
to take to Intel's and NVIDIA's own tools.

It is a convenience, not proof. Two things it cannot do that the tool does:

* See which certificate your own connection used. Browsers do not tell a
  page that. So `tls-key` checks that the transparency log holds a
  certificate for the key the answer names, as `receipt verify` does, not
  that your connection used it.
* Prove its own code. You run what GitHub Pages serves. The workflow
  `.github/workflows/pages.yml` builds it from a commit on `main` with
  `web/build.sh` and signs SLSA build provenance; the page shows the SHA-256
  of the WebAssembly your browser loaded and the commit it came from.
  Rebuild with `web/build.sh` (same Go version) and compare
  `build.json`'s `wasm_sha256`, or `gh attestation verify build.json -R
  vgallant-ai/vgain-attest`.

Intel's certificate service and NVIDIA's attestation service do not accept
requests from web pages (no CORS headers), so the page sends those requests
through a relay, `https://vgallant.ai/attest-relay/` (`web/relay/`, a
Cloudflare Worker). It forwards only the Intel PCS and NVIDIA NRAS requests
the checks make, unchanged, and keeps nothing. It is not trusted: the
WebAssembly checks Intel's collateral against Intel's root certificate and
NVIDIA's answer against the pinned NVIDIA keys, so a relay that changed an
answer would make the check fail. Everything else (the service, the
evidence store, Sigstore's TUF repository) the page fetches directly.

The WebAssembly build uses one upstream fix that `in-toto-golang` v0.11.0
lacks (it does not build for `js/wasm`): `web/build.sh` overlays two files
from upstream commit `5e2a46e` on the vendored copy, for that build only.
See `web/_patch/in-toto-golang/README.md`.

## Trust anchors

* Intel: the Intel SGX root CA certificate, in `internal/tdx/intel_sgx_root_ca.pem`
  (SHA-256 of the DER `44a0196b2b99f889b8e149e95b807a350e7424964399e885a7cbb8ccfab674d3`),
  as Intel publishes it at
  `https://certificates.trustedservices.intel.com/Intel_SGX_Provisioning_Certification_RootCA.cer`.
  `go-tdx-guest` embeds the same certificate.
* NVIDIA: the NRAS signing intermediates in `internal/nras/certs/`, pinned
  current and next. NVIDIA does not publish the root for these.
* Sigstore: the trusted root from Sigstore's TUF repository (cached in your
  user cache directory), or a `trusted_root.json` you give with
  `-sigstore-root`.
* The release workflow's Sigstore identity: the workflow
  `.github/workflows/release-manifests.yml` of the public `vgain-private-compute`
  repository, on its `main` branch, issued by GitHub Actions
  (`https://token.actions.githubusercontent.com`), and run on a
  GitHub-hosted runner. A self-hosted runner is refused: it is a machine
  the operator controls. The repository is built into release binaries
  (`vgain-attest version` prints the identity), or give `-manifest-repo`.

## Flags

```
-nonce <hex>                 send this nonce (64 hex characters) instead of a random one
-key <key>                   API key (default $VGAIN_API_KEY); optional, raises the rate limit
-store <url|dir>             the attestation log's evidence store (default https://transparency.vgallant.ai)
-releases <url|dir>          where release manifests are read from (default: the store)
-manifest-repo <url>         the public vgain-private-compute repository (https://github.com/vgallant-ai/vgain-private-compute)
-manifest-identity <id>      instead: another Sigstore certificate identity to require
-manifest-issuer <url>       with -manifest-identity: its OIDC issuer (default GitHub Actions)
-manifest-runner <env>       with -manifest-identity: the runner it must name (default github-hosted)
-release <name>              fail unless the endpoint runs this release
-model-fingerprint <fp>      fail unless the main model disk has this Modelwrap fingerprint
-draft-fingerprint <fp>      likewise for the draft model disk
-evidence <file> -cert <pem> check a saved answer offline (needs -nonce)
-save <file>                 save the answer and the certificate
-sigstore-root <file>        Sigstore trusted_root.json
-allow-unsigned-manifests    read release manifests without checking their signature (exit 3 at best)
-json                        print the result as JSON
```

`vgain-attest key new` makes an API key on your machine as the console's New
Key page does (`sk-ci-` and 32 random bytes) and prints the SHA-256
fingerprint to register. The key never leaves your machine until you use it.

## Provenance

The quote, NRAS and record-checking code is copied from the VGAIN Private
Compute service, so the endpoint's broker and this tool make the same checks:

* `internal/tdx/quote.go`: from the service's `internal/tdxq`.
* `internal/nras`: from the service's `internal/nras`.
* `internal/chain`: from the service's `internal/record` and the auditor's
  store and Rekor checks.
* `internal/manifest`: the types and checks of the manifest generator the
  release CI job runs.
* `internal/air`: the service's `internal/air`, which signs the receipts.
  Its tests run the AIR v1 conformance vectors of
  [cyntrisec/air-v1](https://github.com/cyntrisec/air-v1) (CC BY 4.0, see
  `internal/air/testdata/air-v1/NOTICE.md`).

Libraries: `github.com/google/go-tdx-guest` (Apache-2.0),
`github.com/sigstore/sigstore-go` (Apache-2.0), `github.com/go-jose/go-jose`
(Apache-2.0), `github.com/secure-systems-lab/go-securesystemslib` (MIT),
`github.com/fxamacker/cbor` (MIT), `filippo.io/edwards25519` (BSD-3-Clause).

## Security

Report vulnerabilities as [SECURITY.md](SECURITY.md) describes. What the
service protects, and what it does not:
[THREAT-MODEL.md](https://github.com/vgallant-ai/vgain-private-compute/blob/main/docs/THREAT-MODEL.md).

## License

Apache License 2.0. See `LICENSE`.
