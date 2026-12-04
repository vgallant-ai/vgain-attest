// vgain-attest relay: forwards the browser verifier's requests to Intel PCS
// and NVIDIA NRAS, which do not accept requests from web pages (they send no
// CORS headers). It forwards only the requests below, unchanged, and adds
// the CORS headers a page needs to read the answer.
//
// It is not trusted: the verifier checks Intel's collateral against Intel's
// root certificate and NVIDIA's answer against NVIDIA's pinned keys, exactly
// as the command-line tool does. A relay that changed an answer would make
// the check fail, not pass. It keeps nothing: no request or answer bodies.
//
//   <relay>/<host>/<path>  →  https://<host>/<path>
//
// Deployed as a Cloudflare Worker (wrangler.jsonc). Run your own and pass
// its URL to the verifier as relay if you prefer.

const ROUTES = [
  // Intel PCS: PCK certificate revocation list, TDX TCB info, TDX QE identity.
  { host: 'api.trustedservices.intel.com', method: 'GET', path: /^\/sgx\/certification\/v4\/pckcrl$/, query: /^\?ca=(processor|platform)&encoding=der$/ },
  // tcbEvaluationDataNumber: the checks ask for a newer TCB evaluation when
  // Intel's default answer is older than their floor.
  { host: 'api.trustedservices.intel.com', method: 'GET', path: /^\/tdx\/certification\/v4\/tcb$/, query: /^\?fmspc=[0-9a-fA-F]{12}(&tcbEvaluationDataNumber=[0-9]{1,4})?$/ },
  { host: 'api.trustedservices.intel.com', method: 'GET', path: /^\/tdx\/certification\/v4\/qe\/identity$/, query: /^(\?tcbEvaluationDataNumber=[0-9]{1,4})?$/ },
  // Intel's root CA revocation list (the URL in Intel's root certificate).
  { host: 'certificates.trustedservices.intel.com', method: 'GET', path: /^\/IntelSGXRootCA\.(der|crl)$/, query: /^$/ },
  // NVIDIA NRAS: appraise GPU evidence.
  { host: 'nras.attestation.nvidia.com', method: 'POST', path: /^\/v[34]\/attest\/gpu$/, query: /^$/ },
];

// The issuer-chain headers the verifier reads from Intel's answers.
const EXPOSE = 'TCB-Info-Issuer-Chain, SGX-Enclave-Identity-Issuer-Chain, SGX-PCK-CRL-Issuer-Chain';
const PREFIX = '/attest-relay/';
const MAX_BODY = 1 << 20; // NRAS evidence for 8 GPUs is well under this

function cors(h) {
  h.set('Access-Control-Allow-Origin', '*');
  h.set('Access-Control-Expose-Headers', EXPOSE);
  h.set('X-Content-Type-Options', 'nosniff');
  h.set('Cache-Control', 'no-store');
  return h;
}

function fail(status, msg) {
  return new Response(JSON.stringify({ error: msg }) + '\n', { status, headers: cors(new Headers({ 'Content-Type': 'application/json' })) });
}

export default {
  async fetch(req, env) {
    const u = new URL(req.url);
    if (!u.pathname.startsWith(PREFIX)) return fail(404, 'not a relay path');
    const rest = u.pathname.slice(PREFIX.length);
    const slash = rest.indexOf('/');
    const host = slash < 0 ? rest : rest.slice(0, slash);
    const path = slash < 0 ? '/' : rest.slice(slash);

    if (req.method === 'OPTIONS') {
      const ok = ROUTES.some((r) => r.host === host && r.path.test(path) && r.method === req.headers.get('Access-Control-Request-Method'));
      if (!ok) return fail(404, 'not relayed');
      const h = cors(new Headers());
      h.set('Access-Control-Allow-Methods', 'GET, POST');
      h.set('Access-Control-Allow-Headers', 'Content-Type');
      h.set('Access-Control-Max-Age', '86400');
      return new Response(null, { status: 204, headers: h });
    }
    const route = ROUTES.find((r) => r.host === host && r.method === req.method && r.path.test(path) && r.query.test(u.search));
    if (!route) return fail(404, 'not relayed: only the Intel PCS and NVIDIA NRAS requests the verifier makes');

    if (env.LIMIT) {
      const { success } = await env.LIMIT.limit({ key: req.headers.get('CF-Connecting-IP') || 'none' });
      if (!success) return fail(429, 'too many requests: try again in a minute');
    }

    const target = 'https://' + host + path + u.search;
    let up;
    if (req.method === 'GET') {
      // Intel's collateral changes at most daily: cache it for an hour.
      up = await fetch(target, { headers: { Accept: '*/*' }, cf: { cacheTtl: 3600, cacheEverything: true } });
    } else {
      const body = await req.arrayBuffer();
      if (body.byteLength > MAX_BODY) return fail(413, 'evidence too large');
      up = await fetch(target, { method: 'POST', body, headers: { 'Content-Type': 'application/json', Accept: 'application/json' } });
    }

    const h = new Headers();
    for (const k of ['Content-Type', 'TCB-Info-Issuer-Chain', 'SGX-Enclave-Identity-Issuer-Chain', 'SGX-PCK-CRL-Issuer-Chain']) {
      const v = up.headers.get(k);
      if (v !== null) h.set(k, v);
    }
    return new Response(up.body, { status: up.status, headers: cors(h) });
  },
};
