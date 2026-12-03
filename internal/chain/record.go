package chain

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/google/go-tdx-guest/verify/trust"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"

	"github.com/vgallant-ai/vgain-attest/internal/binding"
	"github.com/vgallant-ai/vgain-attest/internal/tdx"
)

const (
	StatementType = "https://in-toto.io/Statement/v1"
	PayloadType   = "application/vnd.in-toto+json"

	GenesisType  = "https://vgallant.ai/vgain-private-compute/broker-genesis/v1"
	IssuanceType = "https://vgallant.ai/vgain-private-compute/issuance/v1"
)

// Statement is an in-toto Statement v1.
type Statement struct {
	Type    string `json:"_type"`
	Subject []struct {
		Name   string            `json:"name"`
		Digest map[string]string `json:"digest"`
	} `json:"subject"`
	PredicateType string          `json:"predicateType"`
	Predicate     json.RawMessage `json:"predicate"`
}

func (st *Statement) subject(name string) string {
	for _, s := range st.Subject {
		if s.Name == name {
			return s.Digest["sha256"]
		}
	}
	return ""
}

// Report is what a broker's appraisal established (the part of it this
// package checks). Every *_sha256 names a store blob.
type Report struct {
	SPKISHA256        string       `json:"spki_sha256"`
	Nonce             string       `json:"nonce"`
	Binding           string       `json:"binding"`
	Measurements      tdx.Measured `json:"measurements"`
	AttestationSHA256 string       `json:"attestation_sha256"`
	QuoteSHA256       string       `json:"quote_sha256"`
	IntelDCAP         string       `json:"intel_dcap"`
	GPUEvidenceSHA256 string       `json:"gpu_evidence_sha256,omitempty"`
	GPU               *struct {
		GPUs         int    `json:"gpus"`
		AnswerSHA256 string `json:"answer_sha256"`
	} `json:"nras,omitempty"`
	Trustee struct {
		TokenSHA256 string              `json:"token_sha256"`
		Policies    map[string]string   `json:"policy_sha256"`
		Enclave     *TrusteeAttestation `json:"enclave,omitempty"`
	} `json:"trustee"`
	At time.Time `json:"at"`
}

// TrusteeAttestation is what the broker established about the Trustee
// enclave that answered its appraisal: a fresh attest-v1 quote binding the
// enclave's TLS key (the key the broker's gRPC connection was pinned to) and
// the broker's nonce.
type TrusteeAttestation struct {
	SPKISHA256        string       `json:"spki_sha256"`
	Nonce             string       `json:"nonce"`
	AttestationSHA256 string       `json:"attestation_sha256"`
	QuoteSHA256       string       `json:"quote_sha256"`
	Measurements      tdx.Measured `json:"measurements"`
	IntelDCAP         string       `json:"intel_dcap"`
}

func (r *Report) referenced() []string {
	out := []string{r.AttestationSHA256, r.Trustee.TokenSHA256}
	if e := r.Trustee.Enclave; e != nil {
		out = append(out, e.AttestationSHA256)
	}
	for _, p := range r.Trustee.Policies {
		out = append(out, p)
	}
	if r.GPU != nil {
		out = append(out, r.GPU.AnswerSHA256)
	}
	sort.Strings(out)
	return slices.Compact(out)
}

// Genesis is a genesis record's predicate.
type Genesis struct {
	Broker          string  `json:"broker"`
	Release         string  `json:"release"`
	Statement       []byte  `json:"statement"`
	StatementSHA256 string  `json:"statement_sha256"`
	SigningKeySPKI  []byte  `json:"signing_key_spki"`
	Appraisal       *Report `json:"appraisal"`
}

// BrokerStatement is the broker's genesis statement: its SHA-256 is the
// nonce of the broker's own attest-v1 evidence, so the broker's quote vouches
// for the record signing key the statement names.
type BrokerStatement struct {
	Format     string `json:"format"`
	Broker     string `json:"broker"`
	Release    string `json:"release"`
	Domain     string `json:"domain"`
	SigningKey struct {
		Alg        string `json:"alg"`
		Thumbprint string `json:"jwk_thumbprint"`
		SPKISHA256 string `json:"spki_sha256"`
	} `json:"signing_key"`
	TLSSPKISHA256 string    `json:"tls_spki_sha256"`
	Created       time.Time `json:"created"`
}

// Issuance is an issuance record's predicate.
type Issuance struct {
	Broker      string         `json:"broker"`
	Release     string         `json:"release"`
	Genesis     string         `json:"genesis_statement_sha256"`
	Slot        string         `json:"slot"`
	Names       []string       `json:"names"`
	Issuer      string         `json:"issuer"`
	Serial      string         `json:"serial"`
	NotBefore   time.Time      `json:"not_before"`
	NotAfter    time.Time      `json:"not_after"`
	LeafSHA256  string         `json:"leaf_sha256"`
	ChainSHA256 string         `json:"chain_sha256"`
	Accepted    []tdx.Measured `json:"accepted"`
	Appraisal   *Report        `json:"appraisal"`
	Time        time.Time      `json:"time"`
}

// Envelope reads the DSSE envelope stored as blob h.
func Envelope(r Reader, h string) (*dsse.Envelope, error) {
	b, err := Blob(r, h)
	if err != nil {
		return nil, fmt.Errorf("record: %w", err)
	}
	var env dsse.Envelope
	if err := json.Unmarshal(b, &env); err != nil {
		return nil, errors.New("record is not a DSSE envelope")
	}
	return &env, nil
}

func decodeB64(s string) ([]byte, error) {
	for _, e := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
		if b, err := e.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, base64.CorruptInputError(0)
}

// OpenStatement decodes an envelope's statement without checking its
// signature.
func OpenStatement(env *dsse.Envelope) (*Statement, error) {
	if env.PayloadType != PayloadType || len(env.Signatures) != 1 {
		return nil, errors.New("record: not a single-signature in-toto envelope")
	}
	p, err := decodeB64(env.Payload)
	if err != nil {
		return nil, err
	}
	var st Statement
	if err := json.Unmarshal(p, &st); err != nil {
		return nil, err
	}
	if st.Type != StatementType {
		return nil, errors.New("record: not an in-toto Statement v1")
	}
	return &st, nil
}

// KeyID is a record key's DSSE keyid: its RFC 7638 SHA-256 JWK thumbprint,
// base64url.
func KeyID(pub *ecdsa.PublicKey) (string, error) {
	t, err := (&jose.JSONWebKey{Key: pub}).Thumbprint(crypto.SHA256)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(t), nil
}

type ecdsaVerifier struct {
	pub *ecdsa.PublicKey
	id  string
}

func (k *ecdsaVerifier) Verify(_ context.Context, data, sig []byte) error {
	h := sha256.Sum256(data)
	if !ecdsa.VerifyASN1(k.pub, h[:], sig) {
		return errors.New("record: signature does not verify")
	}
	return nil
}
func (k *ecdsaVerifier) KeyID() (string, error)   { return k.id, nil }
func (k *ecdsaVerifier) Public() crypto.PublicKey { return k.pub }

// verifyEnvelope checks env's one signature (keyid and signature) under pub.
func verifyEnvelope(ctx context.Context, env *dsse.Envelope, pub *ecdsa.PublicKey) error {
	id, err := KeyID(pub)
	if err != nil {
		return err
	}
	if len(env.Signatures) != 1 || env.Signatures[0].KeyID != id {
		return errors.New("record: signed under another keyid")
	}
	v, err := dsse.NewEnvelopeVerifier(&ecdsaVerifier{pub: pub, id: id})
	if err != nil {
		return err
	}
	if _, _, err := v.VerifyAndDecode(ctx, env); err != nil {
		return fmt.Errorf("record: %w", err)
	}
	return nil
}

// GenesisKey is the record signing key a genesis record carries (checked by
// CheckGenesis, which proves the broker's quote vouches for it).
func GenesisKey(env *dsse.Envelope) (*ecdsa.PublicKey, error) {
	st, err := OpenStatement(env)
	if err != nil {
		return nil, err
	}
	var p Genesis
	if err := json.Unmarshal(st.Predicate, &p); err != nil {
		return nil, errors.New("genesis predicate does not parse")
	}
	pk, err := x509.ParsePKIXPublicKey(p.SigningKeySPKI)
	key, ok := pk.(*ecdsa.PublicKey)
	if err != nil || !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("genesis signing key is not ECDSA P-256")
	}
	return key, nil
}

// CheckedGenesis is a genesis record that passed CheckGenesis.
type CheckedGenesis struct {
	Pred     Genesis
	Broker   BrokerStatement
	Key      *ecdsa.PublicKey
	Measured tdx.Measured
	Trustee  *tdx.Measured // the Trustee enclave that appraised it, if any
}

// CheckGenesis verifies a genesis record: the key it carries verifies the
// envelope; the broker statement names that key; the broker's quote passes
// go-tdx-guest (judged at at), is not a debug TD, and binds the statement's
// SHA-256 under the broker's TLS key; and every blob it names is present.
func CheckGenesis(ctx context.Context, env *dsse.Envelope, r Reader, getter trust.HTTPSGetter, at time.Time) (*CheckedGenesis, error) {
	st, err := OpenStatement(env)
	if err != nil {
		return nil, err
	}
	if st.PredicateType != GenesisType {
		return nil, errors.New("not a genesis record")
	}
	var g CheckedGenesis
	if err := json.Unmarshal(st.Predicate, &g.Pred); err != nil || g.Pred.Appraisal == nil {
		return nil, errors.New("genesis predicate does not parse")
	}
	if g.Key, err = GenesisKey(env); err != nil {
		return nil, err
	}
	if err := verifyEnvelope(ctx, env, g.Key); err != nil {
		return nil, err
	}
	ks := SHA256Hex(g.Pred.SigningKeySPKI)
	ss := SHA256Hex(g.Pred.Statement)
	if g.Pred.StatementSHA256 != ss || st.subject("vpc-broker/"+g.Pred.Broker+"/genesis-statement") != ss ||
		st.subject("vpc-broker/"+g.Pred.Broker+"/signing-key") != ks {
		return nil, errors.New("genesis subjects do not match its statement and key")
	}
	if err := json.Unmarshal(g.Pred.Statement, &g.Broker); err != nil || g.Broker.Format != "vpc-broker-genesis-v1" {
		return nil, errors.New("not a broker genesis statement")
	}
	kid, err := KeyID(g.Key)
	if err != nil {
		return nil, err
	}
	if g.Broker.SigningKey.SPKISHA256 != ks || g.Broker.SigningKey.Thumbprint != kid ||
		g.Broker.Broker != g.Pred.Broker || g.Broker.Release != g.Pred.Release {
		return nil, errors.New("the broker statement names another signing key, broker or release")
	}
	tls, err := hex32(g.Broker.TLSSPKISHA256)
	if err != nil {
		return nil, err
	}
	nonce, _ := hex.DecodeString(ss)
	if g.Measured, err = checkQuote(r, g.Pred.Appraisal, tls, nonce, getter, at); err != nil {
		return nil, fmt.Errorf("broker quote: %w", err)
	}
	if g.Trustee, err = checkTrusteeEnclave(r, g.Pred.Appraisal, getter, at); err != nil {
		return nil, err
	}
	return &g, nil
}

// CheckedIssuance is an issuance record that passed CheckIssuance.
type CheckedIssuance struct {
	Pred       Issuance
	Leaf       *x509.Certificate
	SPKISHA256 string
	Measured   tdx.Measured
	Trustee    *tdx.Measured // the Trustee enclave that appraised it, if any
}

// CheckIssuance verifies an issuance record against its broker's checked
// genesis: the genesis key verifies it; its chain blob's leaf is the
// certificate it names; the slot's quote passes go-tdx-guest, binds the
// record's nonce under the leaf's key, and its measurements are the ones
// appraised and among those the record says the broker accepts; the GPU
// evidence is the one NRAS answered for; and every blob it names is present.
func CheckIssuance(ctx context.Context, env *dsse.Envelope, g *CheckedGenesis, r Reader, getter trust.HTTPSGetter, at time.Time) (*CheckedIssuance, error) {
	st, err := OpenStatement(env)
	if err != nil {
		return nil, err
	}
	if st.PredicateType != IssuanceType {
		return nil, errors.New("not an issuance record")
	}
	if err := verifyEnvelope(ctx, env, g.Key); err != nil {
		return nil, err
	}
	var c CheckedIssuance
	if err := json.Unmarshal(st.Predicate, &c.Pred); err != nil || c.Pred.Appraisal == nil {
		return nil, errors.New("issuance predicate does not parse")
	}
	p := &c.Pred
	if p.Genesis != SHA256Hex(g.Pred.Statement) || p.Broker != g.Pred.Broker {
		return nil, errors.New("issuance record names another broker genesis")
	}
	chainPEM, err := Blob(r, p.ChainSHA256)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(chainPEM)
	if blk == nil {
		return nil, errors.New("chain blob is not PEM")
	}
	if c.Leaf, err = x509.ParseCertificate(blk.Bytes); err != nil {
		return nil, err
	}
	c.SPKISHA256 = SHA256Hex(c.Leaf.RawSubjectPublicKeyInfo)
	names := slices.Clone(c.Leaf.DNSNames)
	pn := slices.Clone(p.Names)
	sort.Strings(names)
	sort.Strings(pn)
	if SHA256Hex(c.Leaf.Raw) != p.LeafSHA256 || c.Leaf.SerialNumber.Text(16) != p.Serial || !slices.Equal(names, pn) {
		return nil, errors.New("the chain's leaf is not the certificate the record names")
	}
	if c.SPKISHA256 != p.Appraisal.SPKISHA256 || st.subject("vpc-slot/"+p.Slot+"/tls-key") != c.SPKISHA256 ||
		st.subject("vpc-slot/"+p.Slot+"/certificate") != p.LeafSHA256 {
		return nil, errors.New("issuance subjects do not match the certificate")
	}
	spki, _ := hex32(c.SPKISHA256)
	nonce, err := hex.DecodeString(p.Appraisal.Nonce)
	if err != nil || len(nonce) != 32 {
		return nil, errors.New("issuance nonce")
	}
	if c.Measured, err = checkQuote(r, p.Appraisal, spki, nonce, getter, at); err != nil {
		return nil, fmt.Errorf("slot quote at issuance: %w", err)
	}
	if !slices.Contains(p.Accepted, c.Measured) {
		return nil, errors.New("the slot's measurements are not among the releases the record says the broker accepts")
	}
	if c.Trustee, err = checkTrusteeEnclave(r, p.Appraisal, getter, at); err != nil {
		return nil, err
	}
	if p.Appraisal.GPU == nil || p.Appraisal.GPUEvidenceSHA256 == "" {
		return nil, errors.New("issuance record has no GPU appraisal")
	}
	att, _ := Blob(r, p.Appraisal.AttestationSHA256)
	a, err := binding.Parse(att)
	if err != nil || a.GPU == nil || SHA256Hex(a.GPU) != p.Appraisal.GPUEvidenceSHA256 {
		return nil, errors.New("the GPU evidence is not the one NRAS appraised")
	}
	return &c, nil
}

// checkQuote fetches every blob the report names, then checks the quote in
// its attestation blob: bound to spki and nonce, the one appraised, valid
// under go-tdx-guest at at, and with the measurements appraised.
func checkQuote(r Reader, rep *Report, spki [32]byte, nonce []byte, getter trust.HTTPSGetter, at time.Time) (tdx.Measured, error) {
	for _, h := range rep.referenced() {
		if _, err := Blob(r, h); err != nil {
			return tdx.Measured{}, err
		}
	}
	att, _ := Blob(r, rep.AttestationSHA256)
	a, err := binding.Parse(att)
	if err != nil {
		return tdx.Measured{}, err
	}
	rd, err := binding.QuoteReportData(a.Quote)
	if err != nil {
		return tdx.Measured{}, err
	}
	if string(rd) != string(binding.ReportData(binding.Digest(spki, nonce))) {
		return tdx.Measured{}, errors.New("the quote is not bound to the key and nonce the record names")
	}
	if SHA256Hex(a.Quote) != rep.QuoteSHA256 {
		return tdx.Measured{}, errors.New("the quote is not the one appraised")
	}
	v, err := tdx.Verify(a.Quote, getter, at)
	if err != nil {
		return tdx.Measured{}, err
	}
	if v.Measured != rep.Measurements {
		return tdx.Measured{}, errors.New("the quote's measurements are not the ones appraised")
	}
	return v.Measured, nil
}

// checkTrusteeEnclave checks the Trustee enclave attestation a report names,
// as checkQuote does a slot's or broker's: the quote binds the enclave's TLS
// key and the broker's nonce, is the one appraised, passes go-tdx-guest at at
// (no debug TD, the TCB floor) and has the measurements recorded. It returns
// nil when the report has no enclave attestation.
func checkTrusteeEnclave(r Reader, rep *Report, getter trust.HTTPSGetter, at time.Time) (*tdx.Measured, error) {
	e := rep.Trustee.Enclave
	if e == nil {
		return nil, nil
	}
	spki, err := hex32(e.SPKISHA256)
	if err != nil {
		return nil, err
	}
	nonce, err := hex.DecodeString(e.Nonce)
	if err != nil || len(nonce) != 32 {
		return nil, errors.New("Trustee enclave nonce")
	}
	att, err := Blob(r, e.AttestationSHA256)
	if err != nil {
		return nil, err
	}
	a, err := binding.Parse(att)
	if err != nil {
		return nil, fmt.Errorf("Trustee enclave: %w", err)
	}
	rd, err := binding.QuoteReportData(a.Quote)
	if err != nil {
		return nil, fmt.Errorf("Trustee enclave: %w", err)
	}
	if string(rd) != string(binding.ReportData(binding.Digest(spki, nonce))) {
		return nil, errors.New("the Trustee enclave's quote is not bound to the key and nonce the record names")
	}
	if SHA256Hex(a.Quote) != e.QuoteSHA256 {
		return nil, errors.New("the Trustee enclave's quote is not the one appraised")
	}
	v, err := tdx.Verify(a.Quote, getter, at)
	if err != nil {
		return nil, fmt.Errorf("Trustee enclave quote: %w", err)
	}
	if v.Measured != e.Measurements {
		return nil, errors.New("the Trustee enclave's quote has other measurements than the record names")
	}
	return &v.Measured, nil
}

func hex32(s string) ([32]byte, error) {
	var out [32]byte
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return out, fmt.Errorf("%q is not a SHA-256", s)
	}
	copy(out[:], b)
	return out, nil
}
