package chain

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
)

// IssuedLeaf finds the certificate the attested broker issued for a TLS key
// (the newest issuance record naming that key's SPKI SHA-256). It only finds
// it: the transparency check verifies the record, its Rekor entry and the
// broker behind it.
func IssuedLeaf(r Reader, spkiHex string) (*x509.Certificate, error) {
	ix, err := ReadIndex(r)
	if err != nil {
		return nil, err
	}
	var best *Entry
	for i, e := range ix.Records {
		if e.Type == "issuance" && e.SPKISHA256 == spkiHex && (best == nil || e.Time.After(best.Time)) {
			best = &ix.Records[i]
		}
	}
	if best == nil {
		return nil, fmt.Errorf("no certificate was issued through the attested broker for TLS key %s", spkiHex)
	}
	env, err := Envelope(r, best.SHA256)
	if err != nil {
		return nil, err
	}
	st, err := OpenStatement(env)
	if err != nil {
		return nil, err
	}
	var p Issuance
	if err := json.Unmarshal(st.Predicate, &p); err != nil {
		return nil, errors.New("issuance predicate does not parse")
	}
	chainPEM, err := Blob(r, p.ChainSHA256)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(chainPEM)
	if blk == nil {
		return nil, errors.New("chain blob is not PEM")
	}
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, err
	}
	if SHA256Hex(leaf.Raw) != best.LeafSHA256 {
		return nil, errors.New("the issuance record's chain does not start with the certificate it names")
	}
	return leaf, nil
}
