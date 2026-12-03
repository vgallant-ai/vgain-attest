// Package tdx verifies Intel TDX quotes with Google's go-tdx-guest (Intel DCAP
// chain and collateral straight from Intel PCS).
//
// PROVENANCE: ParseQuote, VerifyChain(Evaluation) and Measurements are copied
// from VGAIN Private Compute internal/tdxq/quote.go; the brokers run
// the same checks. One difference: this
// copy names Intel's root CA itself (intelRoots) instead of leaving
// go-tdx-guest to fall back on its embedded copy of the same certificate.
package tdx

import (
	"crypto/x509"
	_ "embed"
	"encoding/pem"
	"fmt"
	"time"

	"github.com/google/go-tdx-guest/abi"
	pb "github.com/google/go-tdx-guest/proto/tdx"
	"github.com/google/go-tdx-guest/verify"
	"github.com/google/go-tdx-guest/verify/trust"
)

// ParseQuote decodes raw DCAP bytes into a TDX v4 quote and runs the structural
// sanity checks from the DCAP spec (field sizes, version). It does NOT verify the
// signature chain — see VerifyChain.
func ParseQuote(raw []byte) (*pb.QuoteV4, error) {
	any, err := abi.QuoteToProto(raw)
	if err != nil {
		return nil, fmt.Errorf("attest: parse quote: %w", err)
	}
	q, ok := any.(*pb.QuoteV4)
	if !ok {
		return nil, fmt.Errorf("attest: not a TDX v4 quote (%T)", any)
	}
	if err := abi.CheckQuoteV4(q); err != nil {
		return nil, fmt.Errorf("attest: malformed TDX v4 quote: %w", err)
	}
	return q, nil
}

// VerifyChain runs Intel DCAP verification: the PCK ECDSA certificate chain to
// the Intel roots plus TCB/QE-identity collateral from Intel PCS, judged by
// TCB evaluation MinTCBEvaluation or newer (see Floor). getter, if non-nil,
// is the transport used to fetch collateral (e.g. the same-origin relay); nil
// uses go-tdx-guest's default direct getter. now, if non-zero, fixes the
// validity instant (else time.Now()).
func VerifyChain(q *pb.QuoteV4, getter trust.HTTPSGetter, now time.Time) error {
	_, err := VerifyChainEvaluation(q, getter, now)
	return err
}

// VerifyChainEvaluation is VerifyChain, and says which Intel TCB evaluation
// the quote passed under.
func VerifyChainEvaluation(q *pb.QuoteV4, getter trust.HTTPSGetter, now time.Time) (Evaluation, error) {
	f := &Floor{Inner: getter, Min: MinTCBEvaluation}
	opts := verify.DefaultOptions()
	opts.TrustedRoots = intelRoots()
	opts.GetCollateral = true
	opts.CheckRevocations = true
	opts.Getter = f
	if !now.IsZero() {
		opts.Now = now
	}
	if err := verify.TdxQuote(q, opts); err != nil {
		return Evaluation{}, fmt.Errorf("attest: DCAP chain verify: %w", err)
	}
	return f.Used(), nil
}

// intelSGXRootCA is Intel's SGX Root CA, the root of every TDX quote's PCK
// chain, as Intel publishes it at
// https://certificates.trustedservices.intel.com/Intel_SGX_Provisioning_Certification_RootCA.cer
// (SHA-256 of the DER: IntelSGXRootCASHA256). go-tdx-guest embeds the same
// certificate, but says so on standard output every time it falls back to it,
// which would mix into this tool's report and its -json output.
//
//go:embed intel_sgx_root_ca.pem
var intelSGXRootCA []byte

// IntelSGXRootCASHA256 is the SHA-256 of the DER of intelSGXRootCA.
const IntelSGXRootCASHA256 = "44a0196b2b99f889b8e149e95b807a350e7424964399e885a7cbb8ccfab674d3"

// intelRoots returns a pool holding only Intel's SGX Root CA. It panics if
// the embedded file is not one certificate: that is a build defect.
func intelRoots() *x509.CertPool {
	b, rest := pem.Decode(intelSGXRootCA)
	if b == nil || b.Type != "CERTIFICATE" || len(rest) != 0 {
		panic("tdx: intel_sgx_root_ca.pem must hold exactly one certificate")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		panic("tdx: intel_sgx_root_ca.pem: " + err.Error())
	}
	p := x509.NewCertPool()
	p.AddCert(c)
	return p
}

// Measurements pulls the observed CPU-TEE measurements out of a parsed quote.
func Measurements(q *pb.QuoteV4) (mrtd []byte, rtmrs [4][]byte, reportData []byte) {
	body := q.GetTdQuoteBody()
	if body == nil {
		return nil, rtmrs, nil
	}
	mrtd = body.GetMrTd()
	reportData = body.GetReportData()
	src := body.GetRtmrs()
	for i := 0; i < 4 && i < len(src); i++ {
		rtmrs[i] = src[i]
	}
	return mrtd, rtmrs, reportData
}
