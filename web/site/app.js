// VGAIN Verifier: loads vgain-attest's checks (WebAssembly, built from the
// same source as the command-line tool) and shows what they found, plain
// verdict first and raw evidence last. All checking happens in the
// WebAssembly; this file only loads it and draws the results.

const $ = (s) => document.querySelector(s);
const el = (tag, attrs = {}, ...kids) => {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'class') e.className = v;
    else if (k === 'text') e.textContent = v;
    else e.setAttribute(k, v);
  }
  for (const k of kids) e.append(k);
  return e;
};

// What each check proves, in plain words. The detail line under it is the
// checker's own output.
const STEPS = {
  'tls-key': ['The service key has a logged certificate',
    'The answer names the key the service uses for HTTPS. The public attestation log holds the certificate issued for that key. Your browser does not tell this page which certificate your own connection used: the vgain-attest tool checks that too.'],
  binding: ['The evidence is fresh and made for that key',
    'This page sent a random number. The Intel quote and the GPU evidence both carry a hash of that number and the key, so they were made just now, for this key, and are not replayed from another server.'],
  'tdx-quote': ['Genuine Intel hardware, up to date, not in debug mode',
    "The quote's signature chain is checked up to Intel's root certificate, with Intel's current revocation lists and security levels. Debug mode, which would let the host look inside, is off."],
  release: ['The exact published software is running',
    'The measurements in the quote match a release whose manifest our public GitHub release workflow signed and logged in Sigstore. Anyone can rebuild that release and compare.'],
  gpu: ['Genuine NVIDIA GPUs in confidential mode',
    "NVIDIA's attestation service appraised the GPU evidence, and its answer is signed by a key this checker pins."],
  transparency: ['The certificate was issued inside an enclave, publicly',
    "Our certificate service runs in its own attested enclave, and every certificate it issues is recorded in Sigstore's public Rekor log, so a certificate issued any other way would stand out."],
  receipt: ['The receipt is genuine and well formed',
    'Its Ed25519 signature (COSE_Sign1) is valid and its claims follow the AIR v1 format.'],
  'pq-signature': ['It also has a post-quantum signature',
    'The enclave signed this receipt a second time with ML-DSA-65 (FIPS 204), an algorithm designed to resist quantum computers. Its key is bound into the same Intel quote as the receipt key, so removing or swapping this signature makes the check fail.'],
  request: ['It is for the request you sent',
    'The SHA-256 of the request body equals the hash in the receipt.'],
  response: ['It is for the answer you received',
    'The SHA-256 of the answer bytes equals the hash in the receipt. For a streamed answer, that is every byte before the receipt line.'],
  'receipt-key': ['The signing key lives in the enclave',
    "The enclave's Intel quote was made with a hash of the receipt key (and of its post-quantum key), so the keys were made inside that enclave and never left it."],
  measurements: ["The receipt names the enclave's real measurements",
    "The MRTD and RTMR values in the receipt are the quote's, byte for byte."],
  enclave: ['The enclave could be checked', 'The checks below run on the enclave that signed the receipt.'],
  model: ['The model named is the one the release mounts',
    "The receipt's model hash is the dm-verity root of the model disk in the enclave's signed release, which the enclave mounts read-only and verifies."],
  mode: ['A production enclave signed it', 'Test enclaves mark their receipts as evaluation.'],
};

// On a receipt, two steps mean something slightly different: the evidence
// was made for the receipt key when the enclave started, not for this page.
const RECEIPT_STEPS = {
  binding: ["The enclave's evidence was made for the receipt key",
    "The Intel quote and the GPU evidence carry a hash of the receipt key and the enclave's HTTPS key, so they belong to the enclave that holds this receipt key and are not copied from another server."],
};

const STATUS_WORD = { PASS: 'PASS', FAIL: 'FAIL', WAIVED: 'WAIVED', SKIPPED: 'SKIPPED', 'NOT GIVEN': 'NOT GIVEN' };

function renderSteps(list, checks, extra = {}) {
  list.replaceChildren();
  for (const c of checks) {
    const [label, plain] = extra[c.name] || STEPS[c.name] || [c.name, ''];
    const st = el('span', { class: 'st', 'data-s': c.status, text: STATUS_WORD[c.status] || c.status });
    const body = el('div', { class: 'sx' });
    if (plain) body.append(el('p', { text: plain }));
    body.append(el('div', { class: 'detail', text: c.detail }));
    const d = el('details', {}, el('summary', {}, st, el('span', { class: 'sl', text: label })), body);
    if (c.status === 'FAIL') d.open = true;
    list.append(el('li', {}, d));
  }
}

function count(checks) {
  const run = checks.filter((c) => c.status !== 'NOT GIVEN');
  return `${run.filter((c) => c.status === 'PASS').length} of ${run.length} passed`;
}

function setVerdict(box, title, sub, state, t, s) {
  box.dataset.state = state;
  title.textContent = t;
  sub.textContent = s;
}

function b64url(s) {
  const b = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4));
  return Uint8Array.from(b, (c) => c.charCodeAt(0));
}
const hex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join('');

function download(name, text, type = 'application/json') {
  const a = el('a', { href: URL.createObjectURL(new Blob([text], { type })), download: name });
  document.body.append(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}

function evidence(box, label, value, file) {
  box.replaceChildren();
  if (!value) {
    box.append(el('p', { class: 'small muted', text: 'Not in this answer.' }));
    return;
  }
  const copy = el('button', { class: 'mini', type: 'button', text: 'Copy' });
  copy.onclick = async () => {
    try { await navigator.clipboard.writeText(value); copy.textContent = 'Copied'; } catch { copy.textContent = 'Copy failed'; }
    setTimeout(() => { copy.textContent = 'Copy'; }, 1400);
  };
  const save = el('button', { class: 'mini', type: 'button', text: 'Download' });
  save.onclick = () => download(file, value, file.endsWith('.json') ? 'application/json' : 'text/plain');
  box.append(el('div', { class: 'evh' }, el('span', { class: 'small', text: label }), el('span', { class: 'row' }, copy, save)),
    el('pre', {}, el('code', { text: value.length > 20000 ? value.slice(0, 20000) + '\n…' : value })));
}

// ---- Check the Service ----

async function runService() {
  const btn = $('#svc-run');
  const endpoint = $('#svc-endpoint').value.trim() || 'https://api.private.vgallant.ai';
  const release = $('#svc-release').value.trim();
  btn.disabled = true;
  btn.textContent = 'Checking…';
  setVerdict($('#svc-verdict'), $('#svc-title'), $('#svc-sub'), 'running', 'Checking…', 'Asking the service for fresh evidence, then checking it with Intel, NVIDIA and the public logs. About 20 seconds.');
  try {
    const out = JSON.parse(await window.vgainAttest.check({ endpoint, release }));
    const r = out.result;
    const state = r.verdict === 'PASS' ? 'pass' : r.verdict === 'WAIVED' ? 'waived' : 'fail';
    const t = state === 'pass' ? 'Checks Passed in Your Browser' : state === 'waived' ? 'Passed With a Waiver' : 'Could Not Be Verified';
    const s = state === 'fail'
      ? 'Do not send this service confidential data until this passes. Open the failed step below to see why.'
      : `Release ${r.release || '?'} on replica ${r.slot || '?'}, model ${r.model || '?'}. Attested by Intel TDX and NVIDIA.`;
    setVerdict($('#svc-verdict'), $('#svc-title'), $('#svc-sub'), state, t, s);
    $('#svc-meta').textContent = `${new URL(out.endpoint).host} · checked ${new Date(r.checked_at).toLocaleString()} · nonce ${r.nonce.slice(0, 16)}…`;

    for (const p of document.querySelectorAll('#svc-pillars .pillar')) {
      const names = p.dataset.checks.split(' ');
      const mine = r.checks.filter((c) => names.includes(c.name));
      p.dataset.state = mine.length === names.length && mine.every((c) => c.status === 'PASS') ? 'pass'
        : mine.some((c) => c.status === 'FAIL' || c.status === 'SKIPPED') || mine.length < names.length ? 'fail' : 'waived';
    }
    $('#svc-pillars').hidden = false;
    renderSteps($('#svc-list'), r.checks);
    $('#svc-count').textContent = count(r.checks);
    $('#svc-steps').hidden = false;

    const answer = out.answer;
    let quote = '', gpu = '';
    try { quote = hex(b64url(answer.evidence.tdx[1])); } catch { /* not in this answer */ }
    try { gpu = JSON.stringify(JSON.parse(new TextDecoder().decode(b64url(answer.evidence.gpu[1]))), null, 2); } catch { /* not in this answer */ }
    evidence(document.querySelector('[data-ev=quote]'), 'tdx-quote.hex', quote, 'tdx-quote.hex');
    evidence(document.querySelector('[data-ev=gpu]'), 'gpu-evidence.json', gpu, 'gpu-evidence.json');
    evidence(document.querySelector('[data-ev=answer]'), 'attestation.json', JSON.stringify(answer, null, 2), 'attestation.json');
    $('#svc-cmd').textContent = `go install github.com/vgallant-ai/vgain-attest/cmd/vgain-attest@latest\nvgain-attest check ${out.endpoint}`;
    $('#svc-evidence').hidden = false;
  } catch (e) {
    setVerdict($('#svc-verdict'), $('#svc-title'), $('#svc-sub'), 'fail', 'Could Not Be Verified', String(e.message || e));
  } finally {
    btn.disabled = false;
    btn.textContent = 'Check Again';
  }
}

// ---- Check an Answer ----

async function fileBytes(input) {
  const f = input.files && input.files[0];
  return f ? new Uint8Array(await f.arrayBuffer()) : undefined;
}

let lastReceipt = null;

async function runReceipt() {
  const btn = $('#r-run');
  const opts = {
    receipt: $('#r-receipt').value.trim() || undefined,
    pq: $('#r-pq').value.trim() || undefined,
    sse: await fileBytes($('#r-sse')),
    request: await fileBytes($('#r-request')),
    response: await fileBytes($('#r-response')),
    doc: await fileBytes($('#r-doc')),
    nonce: $('#r-nonce').value.trim() || undefined,
    allowEvaluation: $('#r-eval').checked,
  };
  if (!opts.receipt && !opts.sse) {
    $('#r-receipt').focus();
    return;
  }
  if (opts.sse) { opts.receipt = undefined; opts.response = undefined; opts.pq = undefined; }
  btn.disabled = true;
  btn.textContent = 'Checking…';
  $('#r-out').hidden = false;
  $('#r-steps').hidden = true;
  $('#r-save').hidden = true;
  $('#r-facts').replaceChildren();
  setVerdict($('#r-verdict'), $('#r-title'), $('#r-sub'), 'running', 'Checking…', 'Checking the receipt, then the enclave that signed it. About 20 seconds.');
  try {
    const out = JSON.parse(await window.vgainAttest.receipt(opts));
    lastReceipt = out;
    const r = out.result;
    const state = r.verdict === 'PASS' ? 'pass' : r.verdict === 'WAIVED' ? 'waived' : 'fail';
    const t = state === 'pass' ? 'This Answer Checks Out' : state === 'waived' ? 'Passed With a Waiver' : 'This Receipt Does Not Prove Its Claims';
    const gave = r.checks.some((c) => c.name === 'response' && c.status === 'PASS');
    const s = state === 'fail'
      ? 'Open the failed step below to see why.'
      : gave ? 'The named model in the attested enclave produced exactly the answer you gave, and the enclave signed this receipt.'
        : 'The named model in the attested enclave signed this receipt. Add the answer you received to tie the receipt to those exact bytes.';
    setVerdict($('#r-verdict'), $('#r-title'), $('#r-sub'), state, t, s);
    const facts = [
      ['Receipt', r.receipt_id], ['Issued', r.issued_at && !r.issued_at.startsWith('0001') ? new Date(r.issued_at).toLocaleString() : ''],
      ['Model', r.model && `${r.model} (${r.model_version})`], ['Release', r.release], ['Enclave', r.issuer],
      ['Sequence', r.sequence_number ? String(r.sequence_number) : ''],
      ['Post-Quantum Signature', r.receipt_id && (r.post_quantum ? `${r.post_quantum} (FIPS 204), checked` : 'None checked (Ed25519 only)')],
      ['Receipt SHA-256', r.receipt_sha256],
    ];
    for (const [k, v] of facts) if (v) $('#r-facts').append(el('dt', { text: k }), el('dd', { text: v }));
    renderSteps($('#r-list'), r.checks, RECEIPT_STEPS);
    $('#r-count').textContent = count(r.checks);
    $('#r-steps').hidden = false;
    $('#r-save').hidden = false;
    $('#r-save-doc').hidden = !out.doc;
  } catch (e) {
    setVerdict($('#r-verdict'), $('#r-title'), $('#r-sub'), 'fail', 'Could Not Be Checked', String(e.message || e));
  } finally {
    btn.disabled = false;
    btn.textContent = 'Check Receipt';
  }
}

// ---- Tabs ----

function route() {
  const [tab, q] = (location.hash.slice(1) || 'service').split('?');
  const name = tab === 'answer' ? 'answer' : 'service';
  for (const t of ['service', 'answer']) $('#tab-' + t).hidden = t !== name;
  for (const a of document.querySelectorAll('.tabs a')) {
    if (a.dataset.tab === name) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  }
  // #answer?receipt=<base64url>&pq=<base64url>: a receipt and its
  // post-quantum countersignature handed over in the address. The part
  // after # never leaves your browser.
  if (name === 'answer' && q) {
    const sp = new URLSearchParams(q);
    const rc = sp.get('receipt'), pq = sp.get('pq');
    if (rc && /^[A-Za-z0-9_-]+$/.test(rc)) $('#r-receipt').value = rc;
    if (pq && /^[A-Za-z0-9_-]+$/.test(pq)) $('#r-pq').value = pq;
  }
}

// ---- Loading ----

async function sha256hex(buf) {
  return hex(new Uint8Array(await crypto.subtle.digest('SHA-256', buf)));
}

async function load() {
  const res = await fetch('vgain-attest.wasm.gz');
  if (!res.ok) throw new Error(`the checker: HTTP ${res.status}`);
  const wasm = await new Response(res.body.pipeThrough(new DecompressionStream('gzip'))).arrayBuffer();
  const [sum, build] = await Promise.all([sha256hex(wasm), fetch('build.json').then((r) => r.json()).catch(() => null)]);
  const go = new Go();
  const { instance } = await WebAssembly.instantiate(wasm, go.importObject);
  go.run(instance);
  if (!window.vgainAttest) throw new Error('the checker did not start');

  const foot = $('#build');
  foot.replaceChildren();
  if (build) {
    const ok = build.wasm_sha256 === sum;
    foot.append('Checker built by GitHub Actions from ',
      el('a', { href: `${build.repository}/commit/${build.commit}`, text: `vgain-attest@${build.commit.slice(0, 7)}` }),
      ` with ${build.go}. Its SHA-256, computed in your browser: `, el('code', { text: sum }),
      ok ? ' (matches the build record; ' : ' (DOES NOT match the build record; ',
      el('a', { href: `${build.repository}/attestations`, text: 'build provenance' }),
      '). Rebuild it with web/build.sh and compare.');
  } else {
    foot.append('Checker SHA-256, computed in your browser: ', el('code', { text: sum }), '.');
  }
}

window.addEventListener('hashchange', route);
route();
$('#svc-run').addEventListener('click', runService);
$('#r-run').addEventListener('click', runReceipt);
$('#r-save-doc').addEventListener('click', () => lastReceipt && download(`receipt-doc-${(lastReceipt.result.receipt_id || 'unknown').slice(0, 8)}.json`, JSON.stringify(lastReceipt.doc, null, 2) + '\n'));
$('#r-save-result').addEventListener('click', () => lastReceipt && download(`receipt-check-${(lastReceipt.result.receipt_id || 'unknown').slice(0, 8)}.json`, JSON.stringify(lastReceipt.result, null, 2) + '\n'));

load().then(() => {
  $('#loading').hidden = true;
  $('#svc-run').disabled = false;
  $('#r-run').disabled = false;
  const h = location.hash.slice(1) || 'service';
  if (h.startsWith('service')) runService();
  // Opened from the Playground with a receipt: check it straight away.
  else if (h.startsWith('answer') && $('#r-receipt').value) runReceipt();
}).catch((e) => {
  $('#loading-text').textContent = `The checker could not load: ${e.message || e}. Use the vgain-attest tool instead.`;
  $('#loading').querySelector('.spin').hidden = true;
});
