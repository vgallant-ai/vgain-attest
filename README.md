# vgain-attest

`vgain-attest` checks that a VGAIN Private Compute endpoint is the attested
service it claims to be, before you send it anything. It talks to the endpoint
over an ordinary HTTPS connection, asks it for fresh evidence about that very
connection, and checks the evidence against Intel, NVIDIA and public
transparency logs. Nothing in the check depends on trusting VGAIN.

```
$ vgain-attest check https://api.private.vgallant.ai
endpoint: https://api.private.vgallant.ai
replica:  slot r01, release vpc-2026.12.04-1, model qwen3.8-27b
nonce:    9c92fff3…

PASS    tls-key      the answer names this connection's key: SPKI SHA-256 48144b94… (certificate api.private.vgallant.ai, r01.api.private.vgallant.ai, serial 8402f006…)
PASS    binding      REPORTDATA = hex(SHA-256("attest-v1" 0x00 SPKI-SHA-256 nonce)) = 4230d688…; the GPU evidence's nonce is the digest
PASS    tdx-quote    signed by a genuine Intel TDX platform: PCK chain to Intel's SGX root CA, …; not DEBUG; MRTD 382d7bb6… MRCONFIGID bf62b82a…
PASS    release      measurements are release vpc-2026.12.04-1's (source a0c90d34ef90; …); signed by the release CI job
PASS    gpu          NVIDIA NRAS affirms 1 GPU(s) for nonce 4230d688…: measurements match NVIDIA's reference values, …
PASS    transparency certificate 8402f006… logged in Rekor (index 4244216953, …) by broker b1, whose own quote … is broker release vpcb-2026.12.04-1, which accepts replica release vpc-2026.12.04-1; …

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
| `release` | The quote's MRTD, MRCONFIGID and RTMR0-2 are those of the release the endpoint names, as its release manifest states. The manifest is signed with Sigstore by the release CI job, and the signature is in Sigstore's public Rekor log. Optionally: the release you pinned (`-release`), and the model disk you rebuilt yourself (`-model-fingerprint`). |
| `gpu` | NVIDIA's Remote Attestation Service affirms the GPU evidence for our digest: GPU measurements match NVIDIA's reference values, secure boot is on, debug is off, and the certificate chains are valid and not revoked. NVIDIA's answer is signed by a key that chains to a pinned NVIDIA certificate. |
| `transparency` | The certificate was issued through the attested broker. Its issuance record and the broker's genesis record are in Sigstore's Rekor log. The broker's own quote proves it runs a published broker release. That release's signed manifest accepts the endpoint's release. |

Exit codes: `0` every check passed; `1` a check failed; `2` usage error, or
no answer could be had; `3` passed, but a check was waived (see below).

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

Libraries: `github.com/google/go-tdx-guest` (Apache-2.0),
`github.com/sigstore/sigstore-go` (Apache-2.0), `github.com/go-jose/go-jose`
(Apache-2.0), `github.com/secure-systems-lab/go-securesystemslib` (MIT).

## Security

Report vulnerabilities as [SECURITY.md](SECURITY.md) describes. What the
service protects, and what it does not:
[THREAT-MODEL.md](https://github.com/vgallant-ai/vgain-private-compute/blob/main/docs/THREAT-MODEL.md).

## License

Apache License 2.0. See `LICENSE`.
