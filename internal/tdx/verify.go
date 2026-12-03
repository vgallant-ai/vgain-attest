package tdx

import (
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"github.com/google/go-tdx-guest/verify/trust"
)

// attest-v1 quote layout (TDX quote v4): a 48-byte header, then the TD
// report body. Offsets are into the body.
const (
	quoteHeader   = 48
	offMRTD       = 136
	offMRConfigID = 184
	offRTMR0      = 328
	offReportData = 520
)

// Measured is what a release fixes: MRTD, MRCONFIGID (the SHA-384 of the
// Kata initdata) and RTMR0-2, lowercase hex. RTMR3 is extended at run time
// and is not part of a release.
type Measured struct {
	MRTD       string `json:"mr_td"`
	MRConfigID string `json:"mr_config_id"`
	RTMR0      string `json:"rtmr_0"`
	RTMR1      string `json:"rtmr_1"`
	RTMR2      string `json:"rtmr_2"`
}

// QuoteReportData is the quote's 64-byte REPORTDATA.
func QuoteReportData(q []byte) ([]byte, error) {
	if len(q) < quoteHeader+offReportData+64 {
		return nil, errors.New("quote too short")
	}
	return q[quoteHeader+offReportData : quoteHeader+offReportData+64], nil
}

// QuoteMeasurements reads a quote's release measurements.
func QuoteMeasurements(q []byte) (Measured, error) {
	if len(q) < quoteHeader+offReportData+64 {
		return Measured{}, errors.New("quote too short")
	}
	b := q[quoteHeader:]
	h := func(o int) string { return hex.EncodeToString(b[o : o+48]) }
	return Measured{MRTD: h(offMRTD), MRConfigID: h(offMRConfigID), RTMR0: h(offRTMR0), RTMR1: h(offRTMR0 + 48), RTMR2: h(offRTMR0 + 96)}, nil
}

// Verified is a quote that passed Verify.
type Verified struct {
	Measured     Measured
	TDAttributes string     // 8 bytes, hex, as the quote carries them
	Evaluation   Evaluation // the Intel TCB evaluation it passed under
}

// Verify checks a quote as the brokers do: go-tdx-guest's Intel DCAP
// verification (PCK chain to Intel's root, TCB info and QE identity from
// Intel PCS, revocation lists, TCB evaluation MinTCBEvaluation or newer),
// judged at at (zero: now), and refuses a TD
// with DEBUG set (TDATTRIBUTES bit 0).
func Verify(q []byte, g trust.HTTPSGetter, at time.Time) (*Verified, error) {
	pq, err := ParseQuote(q)
	if err != nil {
		return nil, err
	}
	a := pq.GetTdQuoteBody().GetTdAttributes()
	if len(a) != 8 || a[0]&1 != 0 {
		return nil, errors.New("the TD is in DEBUG mode: its memory is readable by the host")
	}
	ev, err := VerifyChainEvaluation(pq, g, at)
	if err != nil {
		return nil, err
	}
	m, err := QuoteMeasurements(q)
	if err != nil {
		return nil, err
	}
	return &Verified{Measured: m, TDAttributes: hex.EncodeToString(a), Evaluation: ev}, nil
}

// Cache keeps successful Intel PCS collateral answers for a run, so the
// three quotes one check verifies (the replica's, and the broker's and the
// slot's from the log) fetch the platform's collateral once. Intel limits
// anonymous PCS use.
type Cache struct {
	Inner trust.HTTPSGetter // nil: go-tdx-guest's default getter (with retries)

	mu sync.Mutex
	m  map[string]cached
}

type cached struct {
	hdr  map[string][]string
	body []byte
}

func (c *Cache) Get(url string) (map[string][]string, []byte, error) {
	c.mu.Lock()
	e, ok := c.m[url]
	c.mu.Unlock()
	if ok {
		return e.hdr, e.body, nil
	}
	inner := c.Inner
	if inner == nil {
		inner = trust.DefaultHTTPSGetter()
	}
	h, b, err := inner.Get(url)
	if err != nil {
		return nil, nil, err
	}
	c.mu.Lock()
	if c.m == nil {
		c.m = map[string]cached{}
	}
	c.m[url] = cached{h, b}
	c.mu.Unlock()
	return h, b, nil
}
