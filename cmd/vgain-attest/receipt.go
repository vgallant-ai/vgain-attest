package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/vgallant-ai/vgain-attest/internal/air"
	"github.com/vgallant-ai/vgain-attest/internal/check"
	"github.com/vgallant-ai/vgain-attest/internal/receipt"
	"github.com/vgallant-ai/vgain-attest/internal/tdx"
)

const defaultEndpoint = "https://api.private.vgallant.ai"

func runReceipt(args []string) int {
	if len(args) == 0 || args[0] != "verify" {
		fmt.Fprintln(os.Stderr, "usage: vgain-attest receipt verify [flags] <receipt file, or - for stdin>")
		return 2
	}
	fs := flag.NewFlagSet("receipt verify", flag.ContinueOnError)
	reqFile := fs.String("request", "", "the request body you sent, as a file: checks request_hash")
	respFile := fs.String("response", "", "the answer body you received, as a file: checks response_hash")
	sseFile := fs.String("sse", "", "a saved streamed answer: the receipt is its \": air-receipt\" line (and the countersignature its \": air-receipt-pq\" line), and response_hash is checked over every byte before that line")
	pqFile := fs.String("pq", "", "the receipt's ML-DSA-65 countersignature (the AIR-Receipt-PQ header value) as a file")
	docFile := fs.String("doc", "", "the enclave's receipt document (GET /v1/air/attestation) as a file (default: the one the answer carries, if you sent AIR-Attestation: include, else fetch it from -endpoint)")
	endpoint := fs.String("endpoint", defaultEndpoint, "where to fetch the receipt document")
	saveDoc := fs.String("save-doc", "", "save the receipt document to this file; keep it with the receipt")
	nonceHex := fs.String("nonce", "", "the AIR-Nonce header you sent, as hex")
	maxAge := fs.Duration("max-age", 0, "fail if the receipt is older than this (default: no limit)")
	allowEval := fs.Bool("allow-evaluation", false, "accept a receipt from a test enclave (security_mode evaluation): exit 3 at best")
	pin := fs.String("release", "", "fail unless the enclave ran this release")
	tf := addTrustFlags(fs)
	asJSON := fs.Bool("json", false, "print the result as JSON")
	timeout := fs.Duration("timeout", 3*time.Minute, "give up after this long")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: vgain-attest receipt verify [flags] <receipt file, or - for stdin>\n\nThe receipt file holds the AIR-Receipt header value (base64url) or the raw receipt (CBOR).")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	// The receipt, and the answer bytes when a stream was saved whole.
	in := receipt.Input{MaxAge: *maxAge, AllowEvaluation: *allowEval}
	var err error
	switch {
	case *sseFile != "":
		if fs.NArg() != 0 || *respFile != "" {
			return usageErr("-sse carries the receipt and the answer: give no receipt file and no -response")
		}
		b, err := os.ReadFile(*sseFile)
		if err != nil {
			return usageErr("%v", err)
		}
		st, err := receipt.SplitSSE(b)
		if err != nil {
			return usageErr("%s: %v", *sseFile, err)
		}
		in.Receipt, in.Response, in.PQ, in.Doc = st.Receipt, st.Before, st.PQ, st.Doc
	case fs.NArg() == 1:
		var b []byte
		if fs.Arg(0) == "-" {
			b, err = io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
		} else {
			b, err = os.ReadFile(fs.Arg(0))
		}
		if err == nil {
			in.Receipt, err = receipt.Decode(b)
		}
		if err != nil {
			return usageErr("%v", err)
		}
		if *respFile != "" {
			if in.Response, err = os.ReadFile(*respFile); err != nil {
				return usageErr("%v", err)
			}
			in.Doc = receipt.DocFromAnswer(in.Response)
		}
	default:
		fs.Usage()
		return 2
	}
	if *pqFile != "" {
		if in.PQ, err = os.ReadFile(*pqFile); err != nil {
			return usageErr("%v", err)
		}
	}
	if *reqFile != "" {
		if in.Request, err = os.ReadFile(*reqFile); err != nil {
			return usageErr("%v", err)
		}
	}
	if *nonceHex != "" {
		if in.Nonce, err = hex.DecodeString(*nonceHex); err != nil || len(in.Nonce) < 8 || len(in.Nonce) > 64 {
			return usageErr("-nonce must be 8 to 64 bytes as hex")
		}
	}

	// Which enclave signed it: the receipt names its document by hash.
	peek, err := air.Inspect(in.Receipt)
	if err != nil {
		return report(receipt.Fail(err), *asJSON)
	}
	switch {
	case *docFile != "":
		in.Doc, err = os.ReadFile(*docFile)
	case in.Doc == nil:
		in.Doc, err = receipt.FetchDoc(ctx, nil, *endpoint, peek.AttestationDocHash)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "vgain-attest: receipt document: %v\n", err)
		return 2
	}
	if *saveDoc != "" {
		if err := os.WriteFile(*saveDoc, in.Doc, 0o644); err != nil {
			return usageErr("%v", err)
		}
	}

	o := check.Options{Getter: &tdx.Cache{}, PinRelease: *pin}
	if code := tf.apply(&o); code != 0 {
		return code
	}
	return report(receipt.Verify(ctx, in, o), *asJSON)
}

func report(r *receipt.Result, asJSON bool) int {
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(r)
		return r.Exit()
	}
	if r.ReceiptID != "" {
		fmt.Printf("receipt:  %s (issued %s, sequence %d)\n", r.ReceiptID, r.IssuedAt.Format(time.RFC3339), r.Sequence)
		fmt.Printf("model:    %s, %s\n", r.Model, r.ModelVersion)
		fmt.Printf("enclave:  %s, release %s, %s mode\n", r.Issuer, r.Release, r.SecurityMode)
		pq := r.PostQuantum + " (checked)"
		if r.PostQuantum == "" {
			pq = "none checked"
		}
		fmt.Printf("signed:   Ed25519; post-quantum: %s\n\n", pq)
	}
	for _, c := range r.Checks {
		fmt.Printf("%-9s %-12s %s\n", c.Status, c.Name, c.Detail)
	}
	fmt.Println()
	switch r.Verdict {
	case check.Pass:
		fmt.Println("PASS: this answer came from the named model in the attested enclave, and the receipt was signed there.")
	case check.Waived:
		fmt.Println("PASS WITH WAIVER: everything checked passed, but a check was waived (see WAIVED above).")
	default:
		fmt.Println("FAIL: this receipt does not prove what it claims.")
	}
	return r.Exit()
}
