package tdx

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"testing"
)

// The pinned root must be Intel's SGX Root CA, byte for byte, and must be
// what VerifyChainEvaluation hands go-tdx-guest.
func TestIntelRootPinned(t *testing.T) {
	b, rest := pem.Decode(intelSGXRootCA)
	if b == nil || len(rest) != 0 {
		t.Fatal("intel_sgx_root_ca.pem: want exactly one PEM block")
	}
	sum := sha256.Sum256(b.Bytes)
	if got := hex.EncodeToString(sum[:]); got != IntelSGXRootCASHA256 {
		t.Fatalf("root CA SHA-256 = %s, want %s", got, IntelSGXRootCASHA256)
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if c.Subject.CommonName != "Intel SGX Root CA" || !c.IsCA {
		t.Fatalf("subject %q, CA %v", c.Subject.CommonName, c.IsCA)
	}
	want := x509.NewCertPool()
	want.AddCert(c)
	if !intelRoots().Equal(want) {
		t.Fatal("intelRoots() is not the pool of exactly Intel's root")
	}
}
