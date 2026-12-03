package chain

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/secure-systems-lab/go-securesystemslib/dsse"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/sigstore/sigstore/pkg/signature"
)

// Logged checks that a record is in Sigstore's public Rekor log: its
// Sigstore bundle (bundles/<record>.json) carries this exact envelope, the
// log's inclusion proof and checkpoint (and, for Rekor v1, its signed entry
// timestamp) verify under Sigstore's trusted root, any RFC 3161 timestamp
// verifies, and the DSSE signature verifies under key. It returns the
// earliest verified time, at which the record's quotes are then judged.
//
// The bundle's copy of the envelope leaves the signature's keyid empty
// (sigstore-go matches keyids against its own key fingerprint, not the
// record's RFC 7638 one); payload, type and signature must equal the
// record's byte for byte.
func Logged(r Reader, e Entry, env *dsse.Envelope, key *ecdsa.PublicKey, tr root.TrustedMaterial) (time.Time, int64, error) {
	if e.Bundle != "bundles/"+e.SHA256+".json" {
		return time.Time{}, 0, errors.New("the index names another bundle path")
	}
	js, err := r.Get(e.Bundle)
	if err != nil {
		return time.Time{}, 0, fmt.Errorf("Sigstore bundle: %w", err)
	}
	var b bundle.Bundle
	if err := b.UnmarshalJSON(js); err != nil {
		return time.Time{}, 0, fmt.Errorf("Sigstore bundle: %w", err)
	}
	d := b.Bundle.GetDsseEnvelope()
	payload, err1 := base64.StdEncoding.DecodeString(env.Payload)
	if len(env.Signatures) != 1 || err1 != nil {
		return time.Time{}, 0, errors.New("record envelope")
	}
	sig, err2 := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
	if d == nil || err2 != nil || !bytes.Equal(d.GetPayload(), payload) || d.GetPayloadType() != env.PayloadType ||
		len(d.GetSignatures()) != 1 || !bytes.Equal(d.GetSignatures()[0].GetSig(), sig) {
		return time.Time{}, 0, errors.New("the Sigstore bundle carries another envelope than the record")
	}
	kid, err := KeyID(key)
	if err != nil {
		return time.Time{}, 0, err
	}
	sv, err := signature.LoadVerifier(key, crypto.SHA256)
	if err != nil {
		return time.Time{}, 0, err
	}
	keys := root.NewTrustedPublicKeyMaterialFromMapping(map[string]*root.ExpiringKey{kid: root.NewExpiringKey(sv, time.Time{}, time.Time{})})
	vo := []verify.VerifierOption{verify.WithTransparencyLog(1)}
	observed := len(b.GetVerificationMaterial().GetTimestampVerificationData().GetRfc3161Timestamps()) > 0
	for _, t := range b.GetVerificationMaterial().GetTlogEntries() {
		observed = observed || t.GetIntegratedTime() > 0 // Rekor v1
	}
	if observed {
		vo = append(vo, verify.WithObserverTimestamps(1))
	} else {
		vo = append(vo, verify.WithNoObserverTimestamps())
	}
	ver, err := verify.NewVerifier(root.TrustedMaterialCollection{tr, keys}, vo...)
	if err != nil {
		return time.Time{}, 0, err
	}
	res, err := ver.Verify(&b, verify.NewPolicy(verify.WithoutArtifactUnsafe(), verify.WithKey()))
	if err != nil {
		return time.Time{}, 0, fmt.Errorf("Sigstore bundle: %w", err)
	}
	var at time.Time
	for _, t := range res.VerifiedTimestamps {
		if at.IsZero() || t.Timestamp.Before(at) {
			at = t.Timestamp
		}
	}
	var li int64
	if tl := b.Bundle.GetVerificationMaterial().GetTlogEntries(); len(tl) == 1 {
		li = tl[0].GetLogIndex()
	}
	return at, li, nil
}
