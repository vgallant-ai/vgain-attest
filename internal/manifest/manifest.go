// Package manifest reads VGAIN Private Compute release manifests and checks
// their Sigstore signatures.
//
// A release manifest is an in-toto Statement v1 (predicate type
// PredicateType) that CI builds from the release's committed source and
// signs keylessly with cosign: the signature's Fulcio certificate names the
// CI job (identity) and its OIDC issuer, and the signature is in Sigstore's
// public Rekor log. It says which measurements (MRTD, MRCONFIGID, RTMR0-2) a
// release has, what it runs, the model disks it mounts and, for a broker,
// which replica releases it certifies and which Trustee enclave releases it
// accepts as its second checker. A Trustee release (kind "trustee") is the
// enclave that runs Trustee's Attestation Service.
//
// PROVENANCE: the types and Parse are copied from VGAIN Private Compute
// tools/internal/manifest (the generator CI runs); the Verifier is the same
// check as `cosign verify-blob --bundle <m>.sigstore.json
// --certificate-identity <id> --certificate-oidc-issuer <issuer> <m>`.
package manifest

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"

	"github.com/vgallant-ai/vgain-attest/internal/tdx"
)

const (
	StatementType = "https://in-toto.io/Statement/v1"
	PredicateType = "https://vgallant.ai/vgain-private-compute/release-manifest/v1"
)

// ReleaseName is the shape of a release name (it is also a path element).
var ReleaseName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}$`)

var hexRe = regexp.MustCompile(`^[0-9a-f]*$`)

func isHex(s string, n int) bool { return len(s) == n && hexRe.MatchString(s) }

// Subject is an in-toto ResourceDescriptor.
type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// Statement is an in-toto Statement v1.
type Statement struct {
	Type          string          `json:"_type"`
	Subject       []Subject       `json:"subject"`
	PredicateType string          `json:"predicateType"`
	Predicate     json.RawMessage `json:"predicate"`
}

// TD is a release's measurements.
type TD struct {
	MRTD         string `json:"mr_td"`
	MRConfigID   string `json:"mr_config_id"`
	RTMR0        string `json:"rtmr_0"`
	RTMR1        string `json:"rtmr_1"`
	RTMR2        string `json:"rtmr_2"`
	TDAttributes string `json:"td_attributes"`
	Source       string `json:"source"`
}

// Measured is the part of TD a quote is compared with.
func (t TD) Measured() tdx.Measured {
	return tdx.Measured{MRTD: t.MRTD, MRConfigID: t.MRConfigID, RTMR0: t.RTMR0, RTMR1: t.RTMR1, RTMR2: t.RTMR2}
}

func (t TD) check() error {
	switch {
	case !isHex(t.MRTD, 96) || !isHex(t.MRConfigID, 96) || !isHex(t.RTMR0, 96) || !isHex(t.RTMR1, 96) || !isHex(t.RTMR2, 96):
		return errors.New("MRTD, MRCONFIGID and RTMR0-2 must be 96 lowercase hex")
	case !isHex(t.TDAttributes, 16):
		return errors.New("td_attributes must be 16 lowercase hex")
	case t.Source == "":
		return errors.New("td.source must say how the measurements were obtained")
	}
	if a, _ := hex.DecodeString(t.TDAttributes); a[0]&1 != 0 {
		return fmt.Errorf("td_attributes %s has DEBUG set", t.TDAttributes)
	}
	return nil
}

// Predicate is the manifest.
type Predicate struct {
	Release    string        `json:"release"`
	Kind       string        `json:"kind"` // "replica", "broker" or "trustee"
	Source     Source        `json:"source"`
	TD         TD            `json:"td"`
	Initdata   Initdata      `json:"initdata"`
	Runtime    Runtime       `json:"runtime"`
	Containers []Container   `json:"containers"`
	ModelDisks []ModelDisk   `json:"model_disks,omitempty"`
	Software   *SoftwareDisk `json:"software_disk,omitempty"`
	Appraisal  *Appraisal    `json:"appraisal,omitempty"`
}

type Source struct {
	Repository  string `json:"repository,omitempty"`
	Commit      string `json:"commit"`
	ImageCommit string `json:"image_source_commit"`
}

// Initdata is the Kata initdata document; its SHA-384 is MRCONFIGID.
type Initdata struct {
	Path      string `json:"path"`
	Algorithm string `json:"algorithm"`
	SHA384    string `json:"sha384"`
	SHA256    string `json:"sha256"`
}

type Runtime struct {
	RuntimeClass string            `json:"runtime_class"`
	Annotations  map[string]string `json:"kata_annotations"`
	MemoryLimit  string            `json:"memory_limit,omitempty"`
	GPUs         string            `json:"gpus,omitempty"`
}

type Container struct {
	Image string            `json:"image"`
	Args  []string          `json:"args"`
	Env   map[string]string `json:"measured_env,omitempty"`
}

// ModelDisk is one dm-verity model disk. Fingerprint is Modelwrap's
// "<verity root>_<hash offset>_<uuid>": rebuilding the disk from the same
// weights with the same Modelwrap version gives the same fingerprint.
type ModelDisk struct {
	Role            string `json:"role"`
	Repo            string `json:"hf_repo,omitempty"`
	Commit          string `json:"hf_commit,omitempty"`
	Modelwrap       string `json:"modelwrap_version"`
	ModelwrapSHA256 string `json:"modelwrap_sha256"`
	PackSchema      string `json:"pack_schema"`
	Fingerprint     string `json:"fingerprint"`
	VerityRoot      string `json:"verity_root_sha256"`
	HashOffset      int64  `json:"verity_hash_offset"`
	SizeBytes       int64  `json:"size_bytes"`
}

// SoftwareDisk is a replica's dm-verity software disk, mounted read-only at
// /usr/local in the enclave: the vLLM image's /usr/local with the reviewed
// patches, built by image/build-software.sh at image_source_commit from
// BaseImage. Its root hash is in the measured policy, so in MRCONFIGID; a
// rebuild must give VerityRoot.
type SoftwareDisk struct {
	BaseImage  string `json:"base_image"`
	Build      string `json:"build"`
	VerityRoot string `json:"verity_root_sha256"`
	HashOffset int64  `json:"verity_hash_offset"`
}

// Appraisal is what a broker release checks before it certifies a replica.
type Appraisal struct {
	Accepted        []AcceptedRelease `json:"accepted_replicas"`
	AcceptedTrustee []AcceptedRelease `json:"accepted_trustee"` // Trustee enclave releases
	Checkers        []Checker         `json:"checkers"`
	TDX             TDXRules          `json:"tdx"`
	GPU             GPURules          `json:"gpu"`
	Binding         string            `json:"binding"`
}

type Checker struct {
	Name  string `json:"name"`
	Where string `json:"where"`
	What  string `json:"what"`
}

// AcceptedRelease is one replica release the broker certifies.
type AcceptedRelease struct {
	Release string `json:"release,omitempty"`
	tdx.Measured
}

type TDXRules struct {
	TCBStatus        []string `json:"tcb_status"`
	TCBEvaluationMin int      `json:"tcb_evaluation_min"` // Intel TCB evaluation data number
	DebugAllowed     bool     `json:"debug_allowed"`
	Collateral       string   `json:"collateral"`
	GoTDXGuest       string   `json:"go_tdx_guest"`
	Measurements     string   `json:"measurements"`
	TrusteeCPUPolicy string   `json:"trustee_cpu_policy_sha256"`
}

type GPURules struct {
	NRASAffirmed     []string `json:"nras_claims_true"`
	NRASValidChains  []string `json:"nras_cert_chains_valid"`
	DriverVersions   string   `json:"driver_versions"`
	TrusteeGPUPolicy string   `json:"trustee_gpu_policy_sha256"`
}

// Parse reads a manifest and checks that it is internally consistent: one
// image subject and one initdata subject whose SHA-384 is the MRCONFIGID,
// measurements a quote can carry (no DEBUG), and a broker's appraisal. It
// does not check a signature (Verifier does).
func Parse(manifest []byte) (*Predicate, error) {
	var st Statement
	if err := strictJSON(manifest, &st); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	if st.Type != StatementType || st.PredicateType != PredicateType {
		return nil, fmt.Errorf("manifest: statement %q / predicate %q is not a release manifest", st.Type, st.PredicateType)
	}
	var p Predicate
	if err := strictJSON(st.Predicate, &p); err != nil {
		return nil, fmt.Errorf("manifest predicate: %w", err)
	}
	if !ReleaseName.MatchString(p.Release) {
		return nil, fmt.Errorf("manifest: release name %q", p.Release)
	}
	if err := p.TD.check(); err != nil {
		return nil, fmt.Errorf("manifest %s: %w", p.Release, err)
	}
	if p.Initdata.SHA384 != p.TD.MRConfigID {
		return nil, fmt.Errorf("manifest %s: MRCONFIGID is not the initdata's SHA-384", p.Release)
	}
	subjects := 2
	if p.Kind == "trustee" {
		subjects = 3 // and the Attestation Service image
	}
	if len(st.Subject) != subjects || len(st.Subject[0].Digest) != 1 || !isHex(st.Subject[0].Digest["sha256"], 64) ||
		st.Subject[1].Name != "initdata:"+p.Release || len(st.Subject[1].Digest) != 1 || st.Subject[1].Digest["sha384"] != p.TD.MRConfigID ||
		(subjects == 3 && (len(st.Subject[2].Digest) != 1 || !isHex(st.Subject[2].Digest["sha256"], 64))) {
		return nil, fmt.Errorf("manifest %s: subjects are not the image(s) and the initdata", p.Release)
	}
	switch p.Kind {
	case "replica":
		if p.Appraisal != nil {
			return nil, fmt.Errorf("manifest %s: a replica has no appraisal", p.Release)
		}
		if s := p.Software; s != nil && (!isHex(s.VerityRoot, 64) || s.HashOffset <= 0 || !strings.Contains(s.BaseImage, "@sha256:")) {
			return nil, fmt.Errorf("manifest %s: software disk %+v", p.Release, *s)
		}
	case "broker":
		// accepted_trustee is empty in a broker release from before Trustee
		// had its own enclave; its records then name no Trustee enclave.
		if p.Appraisal == nil || len(p.Appraisal.Accepted) == 0 || len(p.Appraisal.Checkers) == 0 {
			return nil, fmt.Errorf("manifest %s: a broker must name the releases it accepts and its checkers", p.Release)
		}
	case "trustee":
		if p.Appraisal != nil || len(p.ModelDisks) != 0 || p.Software != nil || len(p.Containers) != 3 { // pause, the Attestation Service, the front
			return nil, fmt.Errorf("manifest %s: a Trustee release runs the Attestation Service and its front and nothing else", p.Release)
		}
	default:
		return nil, fmt.Errorf("manifest %s: kind %q", p.Release, p.Kind)
	}
	return &p, nil
}

// Measures reports whether a quote's measurements are this release's.
func (p *Predicate) Measures(m tdx.Measured) bool { return p.TD.Measured() == m }

// Disk returns the model disk with the role ("main" or "draft").
func (p *Predicate) Disk(role string) (ModelDisk, bool) {
	i := slices.IndexFunc(p.ModelDisks, func(d ModelDisk) bool { return d.Role == role })
	if i < 0 {
		return ModelDisk{}, false
	}
	return p.ModelDisks[i], true
}

// AcceptedRelease names the replica release a broker manifest accepts with
// measurements m.
func (p *Predicate) AcceptedRelease(m tdx.Measured) (string, error) {
	if p.Kind != "broker" || p.Appraisal == nil {
		return "", fmt.Errorf("%s is not a broker release", p.Release)
	}
	i := slices.IndexFunc(p.Appraisal.Accepted, func(a AcceptedRelease) bool { return a.Measured == m })
	switch {
	case i < 0:
		return "", fmt.Errorf("broker release %s's manifest does not accept these measurements", p.Release)
	case p.Appraisal.Accepted[i].Release == "":
		return "", fmt.Errorf("broker release %s accepts these measurements, but names no release for them", p.Release)
	}
	return p.Appraisal.Accepted[i].Release, nil
}

// AcceptedTrusteeRelease names the Trustee enclave release a broker manifest
// accepts with measurements m.
func (p *Predicate) AcceptedTrusteeRelease(m tdx.Measured) (string, error) {
	if p.Kind != "broker" || p.Appraisal == nil {
		return "", fmt.Errorf("%s is not a broker release", p.Release)
	}
	i := slices.IndexFunc(p.Appraisal.AcceptedTrustee, func(a AcceptedRelease) bool { return a.Measured == m })
	switch {
	case i < 0:
		return "", fmt.Errorf("broker release %s's manifest does not accept this Trustee enclave", p.Release)
	case p.Appraisal.AcceptedTrustee[i].Release == "":
		return "", fmt.Errorf("broker release %s accepts this Trustee enclave, but names no release for it", p.Release)
	}
	return p.Appraisal.AcceptedTrustee[i].Release, nil
}

func strictJSON(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}

// Signer is the CI job whose keyless signature a manifest must carry: the
// values cosign verify-blob takes as --certificate-identity and
// --certificate-oidc-issuer, plus the runner the job ran on. Releases are
// signed by GitHub Actions: GitHubSigner gives the identity of the release
// workflow on the default branch.
type Signer struct {
	Identity string
	Issuer   string
	// RunnerEnvironment is the Fulcio runner-environment extension
	// (OID 1.3.6.1.4.1.57264.1.11) the certificate must carry; empty
	// checks nothing. For GitHub it must be GitHubHosted: a self-hosted
	// runner is a machine the operator controls, so its signature would
	// prove no more than the operator's own.
	RunnerEnvironment string
}

const (
	// GitHubIssuer is the OIDC issuer of GitHub Actions jobs.
	GitHubIssuer = "https://token.actions.githubusercontent.com"
	// GitHubHosted is the runner environment of GitHub's own runners.
	GitHubHosted = "github-hosted"
	// ReleaseWorkflow is the workflow that signs release manifests.
	ReleaseWorkflow = ".github/workflows/release-manifests.yml"
	// ReleaseRef is the ref it signs from: the protected default branch.
	ReleaseRef = "refs/heads/main"
)

// GitHubSigner is the release workflow of repo
// ("https://github.com/vgallant-ai/vgain-private-compute") on ReleaseRef, run on a
// GitHub-hosted runner. Its identity is what cosign verify-blob takes as
// --certificate-identity "<repo>/.github/workflows/release-manifests.yml@refs/heads/main".
func GitHubSigner(repo string) Signer {
	return Signer{Identity: strings.TrimSuffix(repo, "/") + "/" + ReleaseWorkflow + "@" + ReleaseRef, Issuer: GitHubIssuer, RunnerEnvironment: GitHubHosted}
}

// Verifier checks manifests signed by one Signer.
type Verifier struct {
	Signer Signer
	v      *verify.Verifier
	id     verify.CertificateIdentity
}

// NewVerifier checks signatures as cosign verify-blob does against tm (the
// public Sigstore trusted root): a Fulcio certificate for s with an embedded
// SCT, a transparency-log entry, and a signing time observed by the log or a
// timestamp authority inside the certificate's validity.
func NewVerifier(tm root.TrustedMaterial, s Signer) (*Verifier, error) {
	if s.Issuer == GitHubIssuer && s.RunnerEnvironment != GitHubHosted {
		return nil, errors.New("manifest signer: a GitHub Actions signer must require a GitHub-hosted runner")
	}
	return NewVerifierWithOptions(tm, s, verify.WithSignedCertificateTimestamps(1), verify.WithTransparencyLog(1), verify.WithObserverTimestamps(1))
}

// NewVerifierWithOptions is NewVerifier with other verifier options (tests:
// sigstore-go's virtual Sigstore embeds no SCT).
func NewVerifierWithOptions(tm root.TrustedMaterial, s Signer, opts ...verify.VerifierOption) (*Verifier, error) {
	if s.Identity == "" || s.Issuer == "" {
		return nil, errors.New("manifest signer: both the identity and the OIDC issuer are required")
	}
	san, err := verify.NewSANMatcher(s.Identity, "")
	if err != nil {
		return nil, err
	}
	iss, err := verify.NewIssuerMatcher(s.Issuer, "")
	if err != nil {
		return nil, err
	}
	id, err := verify.NewCertificateIdentity(san, iss, certificate.Extensions{RunnerEnvironment: s.RunnerEnvironment})
	if err != nil {
		return nil, err
	}
	v, err := verify.NewVerifier(tm, opts...)
	if err != nil {
		return nil, err
	}
	return &Verifier{Signer: s, v: v, id: id}, nil
}

// Verify checks a manifest's Sigstore bundle over its exact bytes, then the
// manifest.
func (v *Verifier) Verify(manifest, bundleJSON []byte) (*Predicate, error) {
	var b bundle.Bundle
	if err := b.UnmarshalJSON(bundleJSON); err != nil {
		return nil, fmt.Errorf("manifest bundle: %w", err)
	}
	return v.VerifyEntity(manifest, &b)
}

// VerifyEntity is Verify for an already parsed signed entity.
func (v *Verifier) VerifyEntity(manifest []byte, e verify.SignedEntity) (*Predicate, error) {
	pol := verify.NewPolicy(verify.WithArtifact(bytes.NewReader(manifest)), verify.WithCertificateIdentity(v.id))
	if _, err := v.v.Verify(e, pol); err != nil {
		return nil, fmt.Errorf("manifest signature (want %s from %s%s): %w", v.Signer.Identity, v.Signer.Issuer, runnerNote(v.Signer.RunnerEnvironment), err)
	}
	return Parse(manifest)
}

func runnerNote(env string) string {
	if env == "" {
		return ""
	}
	return " on a " + env + " runner"
}
