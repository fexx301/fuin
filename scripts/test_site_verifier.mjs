// Run site/verify.js in Node against the lazy-loaded site certificates and live mutations; compare with Python verdicts.
// Usage: node scripts/test_site_verifier.mjs          (full live check; needs network for NEAR RPC / PCCS / GitHub)
//        node scripts/test_site_verifier.mjs --offline (all 23 certs' local checks + outage deferral, cache invariants, offline tamper refusals, scorer parity)
import fs from 'node:fs';
globalThis.window = globalThis;
for (const f of ['site/vendor/noble.js', 'site/vendor/yaml.js', 'site/vendor/dcap.js', 'site/data.js', 'site/verify.js']) {
  const g = f.endsWith('noble.js') ? '\nglobalThis.Noble = Noble;' : f.endsWith('yaml.js') ? '\nglobalThis.Yaml = Yaml;' : f.endsWith('dcap.js') ? '\nglobalThis.Dcap = Dcap;' : '';
  (0, eval)(fs.readFileSync(f, 'utf8') + g);
}
const OFFLINE = process.argv.includes('--offline');
const ctx = globalThis;
const F = ctx.FUIN, V = ctx.FuinVerify;
const loadCert = (entry) => JSON.parse(fs.readFileSync('site/' + entry.cert_file, 'utf8'));
const loadArchival = (entry) => entry.archival_file ? JSON.parse(fs.readFileSync('site/' + entry.archival_file, 'utf8')) : null;
const cfg = (rec) => ({ supported: F.supported, attested: F.attested_models, registry: F.registry, rpc: F.rpc, pccs: F.pccs, attestationPolicy: F.attestation_policy, tee: F.tee, nrasJwks: F.nras_jwks, sigstoreCas: F.sigstore_cas, recorded: rec });
const clone = (x) => JSON.parse(JSON.stringify(x));

// 1. Page data pins + lazy-cert summary parity
const tp = JSON.parse(fs.readFileSync('policy/tee-v2.json', 'utf8')), pinsNow = tp.scorers.map((s) => s.wasm_sha256).sort();
const pinsOk = JSON.stringify(pinsNow) === JSON.stringify([...F.tee.pins].sort())
  && JSON.stringify(tp.grounders) === JSON.stringify(F.tee.grounders) && JSON.stringify(tp.ground_commits) === JSON.stringify(F.tee.ground_commits);
console.log(`${pinsOk ? 'ok  ' : 'FAIL'} page data carries policy/tee-v2.json's scorer pins${pinsOk ? '' : ' (stale site/data.js: run scripts/build_page.py)'}`);
let fails = pinsOk ? 0 : 1;

const dataSize = fs.statSync('site/data.js').size;
const smallOk = dataSize < 250 * 1024;
console.log(`${smallOk ? 'ok  ' : 'FAIL'} site/data.js is compact summary (${Math.round(dataSize / 1024)} KB, lazy certs in site/certs/)`);
fails += !smallOk;

const rpcCfgOk = F.rpc === 'https://archival-rpc.testnet.fastnear.com' && !('rpc_fallback' in F);
console.log(`${rpcCfgOk ? 'ok  ' : 'FAIL'} page data uses FastNEAR archival RPC with no deprecated near.org fallback (${F.rpc})`);
fails += !rpcCfgOk;

const nrasPol = JSON.parse(fs.readFileSync('policy/nras-jwks.json', 'utf8'));
const nrasKidsNow = nrasPol.keys.map((k) => k.kid).sort();
const nrasOk = F.nras_jwks && JSON.stringify(nrasKidsNow) === JSON.stringify(F.nras_jwks.keys.map((k) => k.kid).sort())
  && Array.isArray(F.sigstore_cas) && F.sigstore_cas.length >= 2;
console.log(`${nrasOk ? 'ok  ' : 'FAIL'} page data carries pinned policy/nras-jwks.json (${nrasKidsNow.length} keys) and sigstore Fulcio CAs (${(F.sigstore_cas || []).length})`);
fails += !nrasOk;

let metaOk = 0, metaTotal = 0;
for (const r of F.rounds) for (const e of r.certs) {
  metaTotal++;
  const c = loadCert(e);
  const a = loadArchival(e);
  const ok = !('cert' in e) && c.run.model_id === e.model_id && c.run.total_score === e.total_score
    && c.benchmark.n === e.n && c.run.run_index === e.run_index
    && Boolean((c.run.evidence || {}).tee_score) === e.has_tee_score
    && Boolean((c.run.evidence || {}).tee_ground) === e.has_tee_ground
    && Boolean((c.run.evidence || {}).tee_asked) === e.has_tee_asked
    && (c.audit.reveals || []).length === e.reveals_count
    && Boolean(a && a.v === 'fuin-archival-v1');
  metaOk += ok ? 1 : 0;
}
console.log(`${metaOk === metaTotal ? 'ok  ' : 'FAIL'} lazy cert + archival sidecar files match site/data.js summary: ${metaOk}/${metaTotal}`);
fails += metaOk !== metaTotal;

// 2. LoRA-served models parity
const SERVED = { 'vllm base': null, 'vllm adapter': ['U/L', '196c06e3'], 'sglang adapter': [null, null], 'sglang prefix': 'none', 'not served': 'none' };
for (const [name, cmd, model] of JSON.parse(fs.readFileSync('tests/fixtures/served-as-cases.json', 'utf8'))) {
  const got = V.servedAs(cmd, model), want = SERVED[name];
  const ok = want === 'none' ? got === null : want === null ? got && got.adapter === null : got && got.adapter && got.adapter.weights === want[0] && got.adapter.revision === want[1];
  fails += !ok; console.log(`${ok ? 'ok  ' : 'FAIL'} served as: ${name}`);
}

// 3. Offline cache-invariant checks: FMSPC key parsing & compose file_sha256 checked on EVERY read
const baseEntry = F.rounds.find((r) => r.id === 'near-dev-60-r1').certs.find((e) => /qwen/i.test(e.model_id));
const base = loadCert(baseEntry);
{
  const rep = base.run.model_report.model_attestations[0];
  const k1 = V.parseQuoteKey(Uint8Array.from(rep.intel_quote.match(/../g), (x) => parseInt(x, 16)));
  const k2 = V.parseQuoteKey(Uint8Array.from(rep.compose_manager_attestation.quote.match(/../g), (x) => parseInt(x, 16)));
  const ok = !!(k1 && k2 && k1.key === k2.key && k1.key.startsWith('TDX:') && k1.pemChain.includes('BEGIN CERTIFICATE'));
  console.log(`${ok ? 'ok  ' : 'FAIL'} parseQuoteKey extracts identical (type, fmspc, ca) for model + compose-manager quotes (${k1 && k1.key})`);
  fails += !ok;
}
{
  V.resetCaches();
  const origDcap = ctx.Dcap, origFetch = globalThis.fetch;
  let collateralFetches = 0, composeFetches = 0;
  const fakeRawCompose = 'services:\n  s:\n    image: nearaidev/vllm@sha256:' + 'a'.repeat(64) + '\n    command: vllm serve Qwen/Qwen3.8-27B --served-model-name Qwen/Qwen3.8-27B --revision 12345678\n';
  const goodSha = V.hex(await V.sha256(new TextEncoder().encode(fakeRawCompose)));
  const c1 = clone(base), cma = c1.run.model_report.model_attestations[0].compose_manager_attestation;
  delete c1.run.evidence.tee_score;
  cma.actions = [{ action: 'compose_up', tag: 'v1', commit: '1'.repeat(40), file: 'prod/a.yaml', file_sha256: goodSha, services: ['s'] }];
  const ah1 = V.hex(await V.sha256(new TextEncoder().encode(V.jcs(cma.actions))));
  cma.actions_hash = ah1; cma.report_data = ah1 + c1.run.preflight_nonce;

  const rep0 = c1.run.model_report.model_attestations[0];
  const ch = V.hex(await V.sha256(new TextEncoder().encode(rep0.info.tcb_info.app_compose)));
  const signer = rep0.signing_address.toLowerCase().replace(/^0x/, '');
  let rt = new Uint8Array(48);
  for (const ev of rep0.event_log) {
    if (ev.imr !== 3) continue;
    const le = new Uint8Array(4); new DataView(le.buffer).setUint32(0, ev.event_type, true);
    const enc = new TextEncoder(), u = (s) => Uint8Array.from(s.match(/../g) || [], (x) => parseInt(x, 16));
    const cat = (ps) => { const o = new Uint8Array(ps.reduce((n, p) => n + p.length, 0)); let off = 0; for (const p of ps) { o.set(p, off); off += p.length; } return o; };
    const d = new Uint8Array(await crypto.subtle.digest('SHA-384', cat([le, enc.encode(':' + ev.event + ':'), u(ev.event_payload)])));
    rt = new Uint8Array(await crypto.subtle.digest('SHA-384', cat([rt, d])));
  }
  const entryPol = Object.values(F.attestation_policy.models[c1.run.model_id])[0];
  const osM = entryPol.os_measurements[0];
  const tdBase = { ...osM, td_attributes: '0000000000000000', mr_config_id: '01' + ch + '00'.repeat(15), rt_mr3: V.hex(rt) };
  const modelRd = signer.padEnd(64, '0') + c1.run.preflight_nonce;
  let activeRd = cma.report_data;
  ctx.Dcap = {
    collateral: async () => { collateralFetches++; return { tcb_info: JSON.stringify({ nextUpdate: '2099-01-01T00:00:00Z' }), pck_certificate_chain: 'orig' }; },
    verify: (quote) => {
      const isModel = V.hex(quote) === rep0.intel_quote;
      return { status: 'UpToDate', advisory_ids: [], report: { TD10: { ...tdBase, report_data: isModel ? modelRd : activeRd } } };
    },
  };
  globalThis.fetch = async (url) => {
    if (String(url).includes('raw.githubusercontent.com')) {
      composeFetches++;
      return { ok: true, status: 200, arrayBuffer: async () => new TextEncoder().encode(fakeRawCompose).buffer };
    }
    throw new Error('offline rpc');
  };
  const offlineCfg = { ...cfg('VERIFIED'), rpc: 'http://127.0.0.1:9', rpcAttempts: 1, rpcRetryMs: 0,
    attestationPolicy: { version: 'test', models: { [c1.run.model_id]: { [ch]: { os_image_hash: rep0.info.os_image_hash, os_measurements: [osM] } } } } };
  const r1 = await V.verify(c1, offlineCfg);
  const c2 = clone(c1), cma2 = c2.run.model_report.model_attestations[0].compose_manager_attestation;
  cma2.actions[0].file_sha256 = '0'.repeat(64);
  const ah2 = V.hex(await V.sha256(new TextEncoder().encode(V.jcs(cma2.actions))));
  cma2.actions_hash = ah2; cma2.report_data = activeRd = ah2 + c2.run.preflight_nonce;
  const r2 = await V.verify(c2, offlineCfg);
  ctx.Dcap = origDcap; globalThis.fetch = origFetch; V.resetCaches();
  const ok = collateralFetches === 1 && composeFetches === 1 && r1.outcome === 'CANT_CERTIFY' && r2.outcome === 'REFUSED' && r2.code === 'attestation_invalid';
  console.log(`${ok ? 'ok  ' : 'FAIL'} FMSPC collateral cache (fetches=${collateralFetches}) + compose cache refuses tampered file_sha256 (fetches=${composeFetches}, r2=${r2.outcome} ${r2.code})`);
  fails += !ok;
}

// 4. Browser RPC retry/backoff parity: throttled-then-OK (honoring Retry-After), exhausted retries -> evidence_unavailable, tampered cert while RPC is down -> REFUSED
{
  const origDcap = ctx.Dcap, origFetch = globalThis.fetch;
  const mkHdrs = (o = {}) => ({ get: (k) => o[k.toLowerCase()] ?? null });
  const mockRpcResult = (cert, method, params) => {
    const { registry: reg, benchmark: b, run: r, audit: a } = cert;
    if (method === 'query') {
      if (params.request_type === 'view_account') return { code_hash: reg.code_hash };
      if (params.request_type === 'view_access_key_list') return { keys: [] };
      if (params.request_type === 'call_function' && params.method_name === 'get_benchmark') {
        const runs = a.round_runs.map((rr) => ({
          model_id: rr.model_id, run_index: rr.run_index, run_root: rr.run_root, total_score: rr.total_score,
          commit_height: rr.model_id === r.model_id && rr.run_index === r.run_index ? r.commit_height : b.seal_height + 1,
        }));
        const rec = { owner: reg.owner, benchmark_id: b.id, root: b.root, n: b.n, policy_hash: b.policy_hash, models: b.models, seal_height: b.seal_height, close_height: a.close_height, runs };
        return { result: Array.from(new TextEncoder().encode(JSON.stringify(rec))) };
      }
    }
    if (method === 'EXPERIMENTAL_tx_status') {
      const txMap = {
        [b.seal_tx]: ['seal', b.seal_block_hash, { benchmark_id: b.id, root: b.root, n: b.n, policy_hash: b.policy_hash, models: b.models }],
        [r.commit_tx]: ['commit_run', 'CommitBlockHash111111111111111111111111111111', { benchmark_id: b.id, model_id: r.model_id, run_root: r.run_root, total_score: r.total_score }],
        [a.close_tx]: ['close_round', a.close_block_hash, { benchmark_id: b.id }],
      };
      const [mname, bhash, args] = txMap[params.tx_hash];
      const rid = 'rcpt-' + mname;
      const action = { FunctionCall: { method_name: mname, args: btoa(JSON.stringify(args)) } };
      return {
        transaction: { actions: [action] },
        transaction_outcome: { outcome: { receipt_ids: [rid] } },
        receipts: [],
        receipts_outcome: [{ id: rid, block_hash: bhash, outcome: { executor_id: reg.account, status: { SuccessValue: '' } } }],
      };
    }
    if (method === 'block') {
      const bid = params.block_id;
      if (bid == null) return { header: { height: a.seed_height + 10, hash: 'FinalHash11111111111111111111111111111111111', prev_height: a.seed_height + 9 } };
      if (bid === b.seal_block_hash || bid === b.seal_height) return { header: { height: b.seal_height, hash: b.seal_block_hash, prev_height: b.seal_height - 1 } };
      if (bid === 'CommitBlockHash111111111111111111111111111111') return { header: { height: r.commit_height, hash: bid, prev_height: r.commit_height - 1 } };
      if (bid === a.close_block_hash || bid === a.close_height) return { header: { height: a.close_height, hash: a.close_block_hash, prev_height: a.close_height - 1 } };
      if (bid === a.seed_height || bid === a.seed_block_hash) return { header: { height: a.seed_height, hash: a.seed_block_hash, prev_height: a.close_height + 1 } };
    }
    throw new Error('unexpected mock rpc: ' + method + ' ' + JSON.stringify(params));
  };

  // 4a. Direct rpc() retry sequence honoring Retry-After on the same FastNEAR endpoint
  V.resetCaches();
  const seenUrls = [], sleeps = [];
  const seq = [
    { status: 429, headers: mkHdrs({ 'retry-after': '5' }), json: async () => ({}) },
    { status: 200, headers: mkHdrs(), json: async () => ({ jsonrpc: '2.0', error: { code: -429, message: 'TOO_MANY_REQUESTS' } }) },
    { status: 503, headers: mkHdrs({ 'retry-after': '7' }), json: async () => ({}) },
    new Error('socket hang up'),
    { status: 200, headers: mkHdrs(), json: async () => ({ jsonrpc: '2.0', result: { ok: 1 } }) },
  ];
  V.configureRpc({ rpcAttempts: 6, rpcRetryMs: 600, rpcSleep: async (ms) => { sleeps.push(ms); } });
  globalThis.fetch = async (url) => {
    seenUrls.push(String(url));
    const nxt = seq.shift();
    if (nxt instanceof Error) throw nxt;
    return nxt;
  };
  const rpcRes = await V.rpc(F.rpc, 'block', { finality: 'final' });
  const rpcSeqOk = rpcRes && rpcRes.ok === 1 && seenUrls.length === 5 && seenUrls.every((u) => u === F.rpc)
    && JSON.stringify(sleeps) === JSON.stringify([5000, 2000, 7000, 4800]);
  console.log(`${rpcSeqOk ? 'ok  ' : 'FAIL'} browser rpc retries same FastNEAR endpoint and honors Retry-After (sleeps=${JSON.stringify(sleeps)})`);
  fails += !rpcSeqOk;

  // 4b. Full verify(): throttled-then-OK -> VERIFIED; exhausted retries -> CANT_CERTIFY evidence_unavailable naming FUIN_TESTNET_RPC; tampered cert while RPC is down -> REFUSED
  const fakeCompose = 'services:\n  s:\n    image: nearaidev/vllm@sha256:' + 'a'.repeat(64) + '\n    command: vllm serve Qwen/Qwen3.8-27B --served-model-name Qwen/Qwen3.8-27B --revision 12345678\n';
  const goodSha = V.hex(await V.sha256(new TextEncoder().encode(fakeCompose)));
  const cMock = clone(base);
  delete cMock.run.evidence.tee_score;
  const rep0 = cMock.run.model_report.model_attestations[0];
  const cma = rep0.compose_manager_attestation;
  cma.actions = [{ action: 'compose_up', tag: 'v1', commit: '1'.repeat(40), file: 'prod/a.yaml', file_sha256: goodSha, services: ['s'] }];
  const ah = V.hex(await V.sha256(new TextEncoder().encode(V.jcs(cma.actions))));
  cma.actions_hash = ah; cma.report_data = ah + cMock.run.preflight_nonce;
  const ch = V.hex(await V.sha256(new TextEncoder().encode(rep0.info.tcb_info.app_compose)));
  const signer = rep0.signing_address.toLowerCase().replace(/^0x/, '');
  let rt = new Uint8Array(48);
  for (const ev of rep0.event_log) {
    if (ev.imr !== 3) continue;
    const le = new Uint8Array(4); new DataView(le.buffer).setUint32(0, ev.event_type, true);
    const enc = new TextEncoder(), u = (s) => Uint8Array.from(s.match(/../g) || [], (x) => parseInt(x, 16));
    const cat = (ps) => { const o = new Uint8Array(ps.reduce((n, p) => n + p.length, 0)); let off = 0; for (const p of ps) { o.set(p, off); off += p.length; } return o; };
    const d = new Uint8Array(await crypto.subtle.digest('SHA-384', cat([le, enc.encode(':' + ev.event + ':'), u(ev.event_payload)])));
    rt = new Uint8Array(await crypto.subtle.digest('SHA-384', cat([rt, d])));
  }
  const entryPol = Object.values(F.attestation_policy.models[cMock.run.model_id])[0];
  const osM = entryPol.os_measurements[0];
  const tdBase = { ...osM, td_attributes: '0000000000000000', mr_config_id: '01' + ch + '00'.repeat(15), rt_mr3: V.hex(rt) };
  const modelRd = signer.padEnd(64, '0') + cMock.run.preflight_nonce;
  let activeRd = cma.report_data;
  ctx.Dcap = {
    collateral: async () => ({ tcb_info: JSON.stringify({ nextUpdate: '2099-01-01T00:00:00Z' }), pck_certificate_chain: 'orig' }),
    verify: (quote) => ({ status: 'UpToDate', advisory_ids: [], report: { TD10: { ...tdBase, report_data: V.hex(quote) === rep0.intel_quote ? modelRd : activeRd } } }),
  };
  const mockPolicy = { version: 'test', models: { [cMock.run.model_id]: { [ch]: { os_image_hash: rep0.info.os_image_hash, os_measurements: [osM] } } } };

  // Throttled-then-OK full verify
  V.resetCaches();
  const counts = new Map(), fullUrls = [], fullSleeps = [];
  globalThis.fetch = async (url, opts) => {
    if (String(url).includes('raw.githubusercontent.com')) return { ok: true, status: 200, arrayBuffer: async () => new TextEncoder().encode(fakeCompose).buffer };
    fullUrls.push(String(url));
    const body = JSON.parse(opts.body);
    const k = body.method + ':' + JSON.stringify(body.params);
    const n = counts.get(k) || 0; counts.set(k, n + 1);
    if (n === 0) return { status: 429, headers: mkHdrs({ 'retry-after': '3' }), json: async () => ({}) };
    if (n === 1) return { status: 503, headers: mkHdrs(), json: async () => ({}) };
    return { status: 200, headers: mkHdrs(), json: async () => ({ jsonrpc: '2.0', result: mockRpcResult(cMock, body.method, body.params) }) };
  };
  const vRecov = await V.verify(cMock, { ...cfg('VERIFIED'), rpc: F.rpc, rpcAttempts: 5, rpcRetryMs: 600, rpcSleep: async (ms) => { fullSleeps.push(ms); }, attestationPolicy: mockPolicy });
  const recovOk = vRecov.outcome === 'VERIFIED' && fullUrls.every((u) => u === F.rpc) && fullSleeps.includes(3000);
  console.log(`${recovOk ? 'ok  ' : 'FAIL'} browser full verify recovers from HTTP 429 + 503 on FastNEAR (outcome=${vRecov.outcome}, rpcCalls=${fullUrls.length})`);
  fails += !recovOk;

  // Exhausted retries -> CANT_CERTIFY evidence_unavailable naming FUIN_TESTNET_RPC
  V.resetCaches();
  let exhaustedCalls = 0;
  globalThis.fetch = async (url) => {
    if (String(url).includes('raw.githubusercontent.com')) return { ok: true, status: 200, arrayBuffer: async () => new TextEncoder().encode(fakeCompose).buffer };
    exhaustedCalls++;
    return { status: 429, headers: mkHdrs({ 'retry-after': '2' }), json: async () => ({}) };
  };
  const vDown = await V.verify(cMock, { ...cfg('VERIFIED'), rpc: F.rpc, rpcAttempts: 4, rpcRetryMs: 600, rpcSleep: async () => {}, attestationPolicy: mockPolicy });
  const downOk = vDown.outcome === 'CANT_CERTIFY' && vDown.code === 'evidence_unavailable'
    && String(vDown.detail || '').includes('FUIN_TESTNET_RPC') && exhaustedCalls >= 4;
  console.log(`${downOk ? 'ok  ' : 'FAIL'} browser exhausted RPC retries give CANT_CERTIFY evidence_unavailable naming FUIN_TESTNET_RPC (${vDown.outcome} ${vDown.code})`);
  fails += !downOk;

  // Tampered cert (parallel attestation refusal) while RPC exhausts retries with 429 -> REFUSED
  V.resetCaches();
  const cBad = clone(cMock);
  cBad.run.model_report.model_attestations[0].compose_manager_attestation.actions[0].file_sha256 = '0'.repeat(64);
  const badAh = V.hex(await V.sha256(new TextEncoder().encode(V.jcs(cBad.run.model_report.model_attestations[0].compose_manager_attestation.actions))));
  cBad.run.model_report.model_attestations[0].compose_manager_attestation.actions_hash = badAh;
  cBad.run.model_report.model_attestations[0].compose_manager_attestation.report_data = activeRd = badAh + cBad.run.preflight_nonce;
  const vBad = await V.verify(cBad, { ...cfg('VERIFIED'), rpc: F.rpc, rpcAttempts: 4, rpcRetryMs: 600, rpcSleep: async () => {}, attestationPolicy: mockPolicy });
  const badOk = vBad.outcome === 'REFUSED' && vBad.code === 'attestation_invalid';
  console.log(`${badOk ? 'ok  ' : 'FAIL'} browser tampered cert still REFUSED while RPC is exhausting 429 retries (${vBad.outcome} ${vBad.code})`);
  fails += !badOk;

  ctx.Dcap = origDcap; globalThis.fetch = origFetch; V.resetCaches();
}

// 5. Archival verification parity (offline): full verify from sidecar with zero PCCS/GitHub/NRAS network + 4 archival tamper fixtures
{
  const origFetch = globalThis.fetch;
  V.resetCaches();
  const baseArch = loadArchival(baseEntry);
  const cArch = clone(base);
  delete cArch.run.evidence.tee_score;
  const mockRpcOnly = async (url, opts) => {
    if (String(url) !== F.rpc) throw new Error('unexpected non-RPC fetch in archivalOnly mode: ' + url);
    const body = JSON.parse(opts.body);
    const { registry: reg, benchmark: b, run: r, audit: a } = cArch;
    const res = (() => {
      if (body.method === 'query') {
        if (body.params.request_type === 'view_account') return { code_hash: reg.code_hash };
        if (body.params.request_type === 'view_access_key_list') return { keys: [] };
        if (body.params.request_type === 'call_function' && body.params.method_name === 'get_benchmark') {
          const runs = a.round_runs.map((rr) => ({
            model_id: rr.model_id, run_index: rr.run_index, run_root: rr.run_root, total_score: rr.total_score,
            commit_height: rr.model_id === r.model_id && rr.run_index === r.run_index ? r.commit_height : b.seal_height + 1,
          }));
          const rec = { owner: reg.owner, benchmark_id: b.id, root: b.root, n: b.n, policy_hash: b.policy_hash, models: b.models, seal_height: b.seal_height, close_height: a.close_height, runs };
          return { result: Array.from(new TextEncoder().encode(JSON.stringify(rec))) };
        }
      }
      if (body.method === 'EXPERIMENTAL_tx_status') {
        const txMap = {
          [b.seal_tx]: ['seal', b.seal_block_hash, { benchmark_id: b.id, root: b.root, n: b.n, policy_hash: b.policy_hash, models: b.models }],
          [r.commit_tx]: ['commit_run', 'CommitBlockHash111111111111111111111111111111', { benchmark_id: b.id, model_id: r.model_id, run_root: r.run_root, total_score: r.total_score }],
          [a.close_tx]: ['close_round', a.close_block_hash, { benchmark_id: b.id }],
        };
        const [mname, bhash, args] = txMap[body.params.tx_hash];
        const rid = 'rcpt-' + mname;
        return {
          transaction: { actions: [{ FunctionCall: { method_name: mname, args: btoa(JSON.stringify(args)) } }] },
          transaction_outcome: { outcome: { receipt_ids: [rid] } },
          receipts: [],
          receipts_outcome: [{ id: rid, block_hash: bhash, outcome: { executor_id: reg.account, status: { SuccessValue: '' } } }],
        };
      }
      if (body.method === 'block') {
        const bid = body.params.block_id;
        if (bid == null) return { header: { height: a.seed_height + 10, hash: 'FinalHash11111111111111111111111111111111111', prev_height: a.seed_height + 9 } };
        if (bid === b.seal_block_hash || bid === b.seal_height) return { header: { height: b.seal_height, hash: b.seal_block_hash, prev_height: b.seal_height - 1 } };
        if (bid === 'CommitBlockHash111111111111111111111111111111') return { header: { height: r.commit_height, hash: bid, prev_height: r.commit_height - 1 } };
        if (bid === a.close_block_hash || bid === a.close_height) return { header: { height: a.close_height, hash: a.close_block_hash, prev_height: a.close_height - 1 } };
        if (bid === a.seed_height || bid === a.seed_block_hash) return { header: { height: a.seed_height, hash: a.seed_block_hash, prev_height: a.close_height + 1 } };
      }
      throw new Error('unexpected rpc: ' + JSON.stringify(body));
    })();
    return { status: 200, headers: { get: () => null }, json: async () => ({ jsonrpc: '2.0', result: res }) };
  };
  globalThis.fetch = mockRpcOnly;
  const rArch = await V.verify(cArch, { ...cfg(null), rpc: F.rpc, pccs: 'http://127.0.0.1:9', archival: baseArch, archivalOnly: true, rpcAttempts: 1, rpcRetryMs: 0 });
  const archOk = rArch.outcome === 'VERIFIED' && rArch.gpu === 'archival' && rArch.archival && rArch.archival.as_of.endsWith('Z')
    && ['compose', 'nras', 'tdx'].every((s) => rArch.archival.services.includes(s));
  console.log(`${archOk ? 'ok  ' : 'FAIL'} browser archivalOnly verifies TDX+GPU+trace with zero PCCS/GitHub/NRAS fetch and recorded=null (${rArch.outcome} gpu=${rArch.gpu} as_of=${rArch.archival && rArch.archival.as_of})`);
  fails += !archOk;

  // All 4 archival tamper fixtures must be REFUSED in browser too (both default mode and archivalOnly mode, zero network)
  globalThis.fetch = async () => { throw new Error('offline'); };
  for (const [fname, wantCode] of [
    ['archival-forged-nvidia-keys.json', 'attestation_invalid'],
    ['archival-edited-collateral.json', 'attestation_invalid'],
    ['archival-edited-compose.json', 'attestation_invalid'],
    ['archival-swapped-slsa.json', 'provenance_invalid'],
  ]) {
    const fc = JSON.parse(fs.readFileSync('examples/tampered/' + fname, 'utf8'));
    const rDef = await V.verify(fc, { ...cfg(null), rpc: 'http://127.0.0.1:9', pccs: 'http://127.0.0.1:9', rpcAttempts: 1, rpcRetryMs: 0 });
    const rAO = await V.verify(fc, { ...cfg(null), rpc: 'http://127.0.0.1:9', pccs: 'http://127.0.0.1:9', archivalOnly: true, rpcAttempts: 1, rpcRetryMs: 0 });
    const ok = rDef.outcome === 'REFUSED' && rDef.code === wantCode && rAO.outcome === 'REFUSED' && rAO.code === wantCode;
    console.log(`${ok ? 'ok  ' : 'FAIL'} browser tamper fixture ${fname}: default=${rDef.outcome} ${rDef.code}, archivalOnly=${rAO.outcome} ${rAO.code}`);
    fails += !ok;
  }
  // An NVIDIA token signed by a key policy/nras-jwks.json doesn't pin yet (NVIDIA rotates keys daily) is unapproved, not forged
  {
    const [h, rest] = [baseArch.nras.token.split('.')[0], baseArch.nras.token.split('.').slice(1).join('.')];
    const hdr = JSON.parse(Buffer.from(h, 'base64url').toString());
    const unpinnedArch = { ...baseArch, nras: { ...baseArch.nras, token: Buffer.from(JSON.stringify({ ...hdr, kid: 'nv-eat-kid-not-pinned-yet' })).toString('base64url') + '.' + rest } };
    const rU = await V.verify(cArch, { ...cfg(null), rpc: 'http://127.0.0.1:9', pccs: 'http://127.0.0.1:9', archival: unpinnedArch, archivalOnly: true, rpcAttempts: 1, rpcRetryMs: 0 });
    const okU = rU.outcome === 'CANT_CERTIFY' && rU.code === 'nras_key_unapproved';
    console.log(`${okU ? 'ok  ' : 'FAIL'} browser archival token signed by an unpinned NVIDIA key: ${rU.outcome} ${rU.code}`);
    fails += !okU;
  }
  globalThis.fetch = origFetch; V.resetCaches();
}

const check = async (name, cert, want, net = true, over = {}) => {
  const c = { ...cfg('VERIFIED'), rpc: net ? F.rpc : 'http://127.0.0.1:9', pccs: net ? F.pccs : 'http://127.0.0.1:9', ...(net ? {} : { rpcAttempts: 1, rpcRetryMs: 0, collateralRetryMs: 0 }), ...over };
  const verdict = (res) => res.outcome + (res.code ? ' ' + res.code : '') + (res.outcome === 'VERIFIED' && cert.run.evidence && cert.run.evidence.tee_score && res.tee !== 'live' ? ' (TEE not checked)' : '') + (res.outcome === 'VERIFIED' && cert.run.evidence && cert.run.evidence.tee_ground && res.ground !== 'live' ? ' (answer keys not checked)' : '') + (res.outcome === 'VERIFIED' && cert.run.evidence && cert.run.evidence.tee_asked && res.tee !== 'live' ? ' (asked once not checked)' : '') + (res.outcome === 'VERIFIED' && res.trace !== 'live' ? ' (trace not checked)' : '');
  let got = verdict(await V.verify(cert, c)), retries = 0;
  while (net && got === 'CANT_CERTIFY evidence_unavailable' && want !== got && retries < 2) {
    retries++; await new Promise((s) => setTimeout(s, 45000)); got = verdict(await V.verify(cert, c));
  }
  const ok = got === want; fails += !ok;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}: ${got}${ok ? '' : ' (want ' + want + ')'}${retries ? ` (after ${retries} retry for an RPC outage)` : ''}`);
};

const mut = (fn) => { const c = clone(base); fn(c); return c; };
const hintCert = loadCert(F.hint);

if (OFFLINE) {
  // Run every published certificate's full local checks (schema, rows, Merkle roots, policy, all EIP-191 sigs,
  // reveals, TEE local checks) and verify outage deferral with zero network access.
  for (const r of F.rounds) for (const e of r.certs) await check(`${e.file} (local checks + offline deferral)`, loadCert(e), 'CANT_CERTIFY evidence_unavailable', false);
} else {
  // a collateral download that drops once is retried, not refused (runs first: collateral is cached per FMSPC afterwards)
  { const real = ctx.Dcap; let drops = 1;
    ctx.Dcap = { verify: real.verify, collateral: (...a) => (drops-- > 0 ? Promise.reject(new Error('Failed to get collateral')) : real.collateral(...a)) };
    const e0 = F.rounds[0].certs[0];
    await check(`collateral dropped once, then retried (${e0.file})`, loadCert(e0), 'VERIFIED', true, { collateralRetryMs: 100 });
    ctx.Dcap = real; }
  for (const r of F.rounds) for (const e of r.certs) await check(e.file, loadCert(e), 'VERIFIED');
  // All 23 published certificates in archivalOnly mode from sidecars (zero PCCS/GitHub, recorded=null, GPU checked in-browser via pinned policy/nras-jwks.json)
  for (const r of F.rounds) for (const e of r.certs) {
    const res = await V.verify(loadCert(e), { ...cfg(null), rpc: F.rpc, pccs: 'http://127.0.0.1:9', archival: loadArchival(e), archivalOnly: true });
    const ok = res.outcome === 'VERIFIED' && res.gpu === 'archival' && res.archival && res.archival.as_of.endsWith('Z');
    fails += !ok;
    console.log(`${ok ? 'ok  ' : 'FAIL'} ${e.file} (archival sidecar): ${res.outcome}${res.archival ? ' as_of=' + res.archival.as_of : ' ' + res.code}`);
  }
}

await check('edited answer', mut((c) => { const x = c.audit.reveals[0]; const j = JSON.parse(atob(x.response_b64)); j.choices[0].message.content = '1000'; x.response_b64 = btoa(unescape(encodeURIComponent(JSON.stringify(j)))); }), 'REFUSED signature_text_mismatch', !OFFLINE);
await check('inflated total', mut((c) => c.run.total_score++), 'REFUSED total_score_mismatch', !OFFLINE);
await check('changed leaf', mut((c) => { c.run.items[3].benchmark_leaf = '00'.repeat(32); }), 'REFUSED merkle_root_mismatch', !OFFLINE);
await check('changed revealed question', mut((c) => { c.audit.reveals[0].item.question += ' '; }), 'REFUSED reveal_mismatch', !OFFLINE);
await check('altered policy', mut((c) => { c.benchmark.policy.audit.k = 5; }), 'REFUSED policy_mismatch', !OFFLINE);
await check('wrong key', mut((c) => { const it = c.run.items[0]; const s = ctx.Noble.signText(it.signature.text); it.signature.signature = s.signature; it.signature.signing_address = s.address; }), 'REFUSED signer_not_attested_for_model', !OFFLINE);
await check('answer hint (real round)', hintCert, 'REFUSED request_policy_mismatch', !OFFLINE);
await check('relabelled as GPT', mut((c) => { c.run.model_id = 'openai/gpt-5.5'; }), 'CANT_CERTIFY model_not_tee', !OFFLINE);
await check('one-byte salt', mut((c) => { c.audit.reveals[0].salt = 'ab'; }), 'REFUSED certificate_invalid', !OFFLINE);

const teeBase = loadCert(F.rounds.find((r) => r.id === 'near-dev-300-r3').certs.find((e) => /glm/i.test(e.model_id)));
const tmut = (fn) => { const c = clone(teeBase); fn(c.run.evidence.tee_score); return c; };
const rehash = async (ev) => { ev.record.output_hash = V.hex(await V.sha256(new TextEncoder().encode(V.jcs(ev.output)))); };
await check('TEE total edited', tmut((ev) => { ev.output.total++; }), 'REFUSED tee_score_invalid', !OFFLINE);
const rehashed = clone(teeBase); rehashed.run.evidence.tee_score.output.total++; await rehash(rehashed.run.evidence.tee_score);
await check('TEE total edited, output hash recomputed', rehashed, 'REFUSED tee_score_mismatch', !OFFLINE);
await check('TEE total edited and build not pinned', tmut((ev) => { ev.record.wasm_hash = '11'.repeat(32); ev.output.total++; }), 'REFUSED tee_score_invalid', !OFFLINE);

const zr = F.rounds.find((r) => r.mode === 'tee');
if (zr) {
  const zb = loadCert(zr.certs[0]), zmut = (fn) => { const c = clone(zb); fn(c); return c; };
  await check('zero-reveal: sealed scorer swapped', zmut((c) => { c.run.evidence.tee_score.record.wasm_hash = '11'.repeat(32); }), 'REFUSED tee_score_mismatch', !OFFLINE);
  await check('zero-reveal: seal block hash changed', zmut((c) => { c.benchmark.seal_block_hash = '1'.repeat(32); }), 'REFUSED tee_score_mismatch', !OFFLINE);
  await check('zero-reveal: a sample smuggled in', zmut((c) => { c.audit.indices = [0]; }), 'REFUSED audit_sample_mismatch', !OFFLINE);
  if (!OFFLINE) {
    await check('zero-reveal: TEE score removed', zmut((c) => { delete c.run.evidence.tee_score; }), 'CANT_CERTIFY tee_score_missing');
    await check('zero-reveal: uploaded, no recorded GPU result', zb, 'PARTIAL GPU not checked in a browser', true, { recorded: null });
  }
} else { console.log('FAIL no zero-reveal round in site/data.js'); fails++; }

if (!OFFLINE) {
  const other = loadCert(F.rounds.find((r) => r.id === 'near-dev-60-r1').certs.find((e) => !/qwen/i.test(e.model_id))).run;
  await check('commit pointed at another model\'s real commit (height too)', mut((c) => { c.run.commit_tx = other.commit_tx; c.run.commit_height = other.commit_height; }), 'REFUSED record_mismatch');
  await check('cherry-picked sample', mut((c) => { c.audit.indices = [...Array(c.audit.k).keys()]; }), 'REFUSED audit_sample_mismatch');
  await check('flipped TDX quote byte', mut((c) => { const r = c.run.model_report.model_attestations[0]; const q = r.intel_quote; const k = q.length - 200; r.intel_quote = q.slice(0, k) + (q[k] === '0' ? '1' : '0') + q.slice(k + 1); }), 'REFUSED attestation_invalid');
  await check('edited app_compose (MRCONFIGID)', mut((c) => { c.run.model_report.model_attestations[0].info.tcb_info.app_compose += ' '; }), 'REFUSED attestation_invalid');
  await check('unapproved config does not hide registry tampering', mut((c) => { c.benchmark.seal_height += 1; }), 'REFUSED record_mismatch', true,
    { attestationPolicy: { version: 'empty', models: {} } });
  await check('unapproved config alone', base, 'CANT_CERTIFY measurement_unapproved', true, { attestationPolicy: { version: 'empty', models: {} } });
  const polOS = clone(F.attestation_policy);
  for (const e of Object.values(polOS.models[base.run.model_id])) e.os_measurements = [{ mr_td: '00'.repeat(48), rt_mr0: '00'.repeat(48), rt_mr1: '00'.repeat(48), rt_mr2: '00'.repeat(48) }];
  await check('unapproved OS measurements (MRTD, RTMR0-2)', base, 'CANT_CERTIFY measurement_unapproved', true, { attestationPolicy: polOS });
  await check('os_image_hash differs from the policy', mut((c) => { c.run.model_report.model_attestations[0].info.os_image_hash = '00'.repeat(32); }), 'CANT_CERTIFY measurement_unapproved');
  await check('uploaded certificate: no recorded GPU result', base, 'PARTIAL GPU not checked in a browser', true, { recorded: null });
  await check('deployment log edited', mut((c) => { const a = c.run.model_report.model_attestations[0].compose_manager_attestation; const up = a.actions.find((x) => x.action === 'compose_up'); up.file = up.file + '.x'; }), 'REFUSED attestation_invalid');
  await check('deployment attestation removed', mut((c) => { delete c.run.model_report.model_attestations[0].compose_manager_attestation; }), 'CANT_CERTIFY deployment_untraced');
  await check('TEE task id forged', tmut((ev) => { ev.record.task_id++; }), 'REFUSED tee_attestation_invalid');
  await check('TEE scorer build not pinned', tmut((ev) => { ev.record.wasm_hash = '11'.repeat(32); }), 'CANT_CERTIFY tee_unapproved');
  await check('TEE record pointed at another real transaction', tmut((ev) => { ev.transaction_hash = ev.record.transaction_hash = teeBase.benchmark.seal_tx; }), 'REFUSED tee_score_invalid');
  await check('scorer v4 rehearsal (unreadable count attested)', JSON.parse(fs.readFileSync('evidence/2026-11-05-scorer-v4-unreadable-count/cert-e2ee-rehearsal-2-glm-5.3-flash.json', 'utf8')), 'VERIFIED');
}

await check('RPC down, untampered', base, 'CANT_CERTIFY evidence_unavailable', false);
await check('RPC down, tampered signature', mut((c) => { c.run.items[0].signature.text += 'x'; }), 'REFUSED signature_text_mismatch', false);

// scorer parity with Python on every revealed answer
let parity = 0, total = 0;
for (const r of F.rounds) for (const e of r.certs) {
  const cert = loadCert(e);
  const sc = cert.benchmark.policy.scorer.name;
  const scores = Object.fromEntries(cert.run.items.map((i) => [i.i, i.score]));
  for (const x of cert.audit.reveals) { total++; if (V.scoreResponse(x.item, V.b64(x.response_b64), sc) === scores[x.i]) parity++; }
}
console.log(`scorer parity on revealed answers: ${parity}/${total}`); fails += parity !== total;
// scorer parity with Python on 3,600 generated edge cases (Unicode case folding, whitespace, digits): scripts/make_scorer_parity.py
const gen = JSON.parse(fs.readFileSync('tests/fixtures/scorer-parity.json', 'utf8')).cases;
let genOk = 0; for (const c of gen) genOk += V.scoreText(c.item, c.content, false) === c.v1 && V.scoreText(c.item, c.content, true) === c.v2;
console.log(`scorer parity on generated edge cases: ${genOk}/${gen.length}`); fails += genOk !== gen.length;
process.exit(fails ? 1 : 0);
