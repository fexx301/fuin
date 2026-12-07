# OutLayer spike: async execution past NEAR's yield window, long NEAR AI calls, and mainnet readiness, 2026-12-07

Before building mainnet registry v2 (`docs/design/phase3.md`, §2) or asker v3 (§4), Phase 3 gated both on four questions. This note records what we found from OutLayer's source (`out-layer/outlayer` at commit `94cd4d1`), read-only mainnet checks, and live testnet + NEAR AI Cloud probes (total model spend: **$0.025**, well under the $2 limit). No mainnet transactions were sent, no locked accounts were created, and no keys were deleted.

## Summary

| Question | Answer |
|---|---|
| Can OutLayer run an attested execution without NEAR's ~125 s yield window? | **Yes up to 180 s; no beyond 180 s.** On-chain `request_execution` always uses NEAR's 200-block yield (~117–125 s), **but** (a) HTTPS `POST /call/{owner}/{project}` with `"async": true` bypasses the yield window and issues a TDX attestation without `block_height`, and (b) an on-chain worker does not abort when the yield expires — it keeps executing up to 180 s and writes sealed storage. Both paths hit OutLayer's hard **180 s** worker and manifest cap, so 3–6 minute runs are not possible without an upstream cap increase. |
| Does a 2–6 minute NEAR AI call still return a `provider_tee` signature? | **Yes.** Tested live on `Qwen/Qwen3.8-27B`: direct non-streaming calls succeeded at **253.34 s (4 min 13 s)** and **320.07 s (5 min 20 s)** with valid `provider_tee` ECDSA signatures; an E2EE enclave call inside `ask2.fuin.testnet/asker` outlived NEAR's 117.11 s yield window, completed inside OutLayer's 170 s manifest timeout, and stored a valid `provider_tee` signature with `attempts: 1`, `retried: 0`. |
| Does OutLayer run on mainnet with the same attestation and worker-approval model? | **Yes, with one live governance caveat.** `outlayer.near` / `worker.outlayer.near` / `https://api.outlayer.ai` are live (1.69M executions, 6 online workers), `worker.outlayer.near` runs the exact same contract bytecode as testnet, and mainnet request 3000 verifies end-to-end with `fuin`'s verifier logic against two public mainnet archival RPCs. **However**, unlike OutLayer's docs, `worker.outlayer.near`, `outlayer.near` and `dao.outlayer.near` each still carry a `FullAccess` key today and the DAO delay is `600 s` (10 min), not 72 h. |
| Roughly what would a round cost on mainnet? | At `1 NEAR ≈ $2.76` (2026-12-07), **~$4.70–$5.50** one-time setup (mostly 1.5–1.7 NEAR registry contract storage stake), then **~$0.05/round** for zero-reveal `tee-scored-v1` (96 items, 3 models), **~$1.20/round** for on-chain `tee-asked-v1` (40 items × 3 models, 15 s avg), or **~$0.19/round** for hybrid `tee-asked-v1` (HTTPS async asks + on-chain aggregate/asked-check/ground), excluding NEAR AI token spend. |

---

## 1. Execution without NEAR's ~125 s yield window

### What OutLayer's code allows (`out-layer/outlayer` @ `94cd4d1`)

1. **On-chain `request_execution` always yields (`contract/src/execution.rs:338`).** There is no detached or callback-only on-chain entry point; every on-chain request creates a NEAR yield promise (`promise_yield_create("on_execution_response", ...)`) which NEAR times out after 200 blocks (~117–125 s).
2. **HTTPS `POST /call/{owner}/{project}` with `"async": true` bypasses the yield window (`API.md`, `openapi.json`, `worker/src/main.rs:3485–3645`).**
   - Returns immediately with `call_id` and `poll_url`; the caller polls `GET /calls/{call_id}` until `completed` or `failed`.
   - The worker generates and uploads a TDX quote retrievable at `GET /attestations/by-call/{call_id}` (`worker/src/main.rs:3557`).
   - **Attestation difference:** HTTPS call attestations omit `block_height`, `transaction_hash`, and `request_id` (`WORKER_ATTESTATION.md:146`, `worker/src/main.rs:3566`). `caller_account_id` is the payment-key owner. Without a `block_height`, a verifier cannot check `worker.outlayer.<net>.is_measurements_approved` at the exact execution block (only against the unattested coordinator `timestamp` or current state).
   - **Compatibility with Fuin's asker:** `fuin verify` does not check individual `ask` attestations — only the fast on-chain `aggregate` (~1.5–7.5 s), on-chain `asked-check` (~1.5 s), and the project lock at the seal block. In `worker/src/main.rs:2446–2686`, an HTTPS call to a project resolves the same `project_uuid`, sets `storage_account = Signer = payment_key_owner`, derives the same `encryption_keys`, and decrypts the same `secrets_ref` row as an on-chain call by the same owner. `ask/manifest.json` has no `callers` restriction, so `ask2.fuin.testnet/asker` already admits HTTPS calls.
3. **Hard 180-second ceiling across both paths (blocks 3–6 minute runs):**
   - Contract: `contract/src/lib.rs:166` sets `MAX_EXECUTION_SECONDS = 180` (live `/public/pricing` on both mainnet and testnet reports `"max_execution_seconds": 180`).
   - Worker (enforced identically for on-chain and HTTPS `"async": true`): `worker/src/config.rs:362` defaults `MAX_EXECUTION_SECONDS_CAP` to `180`; `worker/src/main.rs:741` clamps `resource_limits.max_execution_seconds` to that cap; `worker/src/executor/wasi_p2.rs:748,777` kills the guest via Wasmtime epoch ticks at `timeout_secs` and `tokio::time::timeout(timeout_secs + 2)`.
   - Outbound HTTP manifest: `worker/src/connector_manifest.rs:44` sets `MAX_HTTP_TIMEOUT_SECS = 180` (any manifest entry declaring `timeout_secs > 180` is refused at parse time, tested at `connector_manifest.rs:1118`). `ask/manifest.json` pins `"timeout_secs": 170` for `cloud-api.near.ai` to leave 10 s for fetching `/v1/signature` and writing sealed storage.
4. **On-chain workers do NOT abort when NEAR's yield expires.** `worker/src/main.rs:3649` runs the guest to completion (up to `max_execution_seconds = 180`) and only calls `near_client.submit_execution_result` afterward. If the guest finishes between ~125 s and 180 s, its sealed storage write has already committed; the worker's `resolve_execution` tx then fails against the expired yield (so no attestation is stored for that timed-out call, and the contract refunds all attached NEAR except the `0.001 NEAR` base fee).

### Live testnet proof on `ask2.fuin.testnet/asker`

We ran two synthetic 1-item E2EE template v3 probes against the existing locked asker (`ask2.fuin.testnet/asker`, build `edb89964…`) targeting `Qwen/Qwen3.8-27B` (`temperature: 0`, attested signer `0x835ab53d20294ef795906dff21ae4c045336aa26`), without touching `registry.fuin.testnet` ([enclave-over125-probe.json](enclave-over125-probe.json)):

| Probe | Step | Transaction | Wall / Enclave time | OutLayer fee + gas | Outcome |
|---|---|---|---|---|---|
| Setup | `keygen` | [`Gt6EnSTu4S…`](https://testnet.nearblocks.io/txns/Gt6EnSTu4SGZ9atieaHvBnJzUbgApkTQVRdGeyqCRPho) | 13.0 s / 1.21 s | 0.001121 + 0.000854 NEAR | Returned X25519 pubkey + sealed secret |
| 2,900 tok | `ask` | [`WhCitrc7UY…`](https://testnet.nearblocks.io/txns/WhCitrc7UYJR4GyK3m4spECswzgGuYBadMqRayj95tR) | 103.0 s / **93.76 s** | 0.010376 + 0.000935 NEAR | Beat yield window; valid `provider_tee` sig, `attempts: 1` |
| 2,900 tok | `aggregate` | [`BvSSrSGfic…`](https://testnet.nearblocks.io/txns/BvSSrSGficEajGLtNFLuaaAaLKCam8QoMyiqAYrkvfoB) | 12.9 s / 1.43 s | 0.001143 + 0.000939 NEAR | `fuin-tee-asked-v1`, `retried: 0` |
| **4,600 tok** | **Call 1 `ask`** | [`6bX2DcYEq4…`](https://testnet.nearblocks.io/txns/6bX2DcYEq4saFCc94F4cnro1siYJax6MmjXRnEChSdMr) | **117.11 s** (blocks 281110409→281110610) | 0.001000 + 0.000882 NEAR | **NEAR yield expired** (`Execution promise failed: Failed. Refunded 0.099 NEAR`) |
| **4,600 tok** | **Call 2 `ask` (at t=190 s)** | [`7QwTH5cSJk…`](https://testnet.nearblocks.io/txns/7QwTH5cSJkDFrEKpaLWjyKo3br92LCzbcRiPD7h5x1ai) | 12.84 s / **1.38 s** | 0.001138 + 0.000935 NEAR | **Returned Call 1's cached `final` record:** `attempts: 1`, `unreadable: False`, valid `provider_tee` ECDSA sig recovering to `0x835ab53d…` |
| **4,600 tok** | **`aggregate`** | [`9AncwBAviN…`](https://testnet.nearblocks.io/txns/9AncwBAviNyEjHb1LvwFx46KKyhZE4iSrug5zdwded5g) | 12.79 s / 1.51 s | 0.001151 + 0.000938 NEAR | `fuin-tee-asked-v1`, **`retried: 0`** |

Call 2 ran in `1,384 ms` (`3.90M` instructions), confirming it made no model call and read the `final` record written by Call 1 after NEAR's 201-block yield expired.

**Explains Round 8 item 32 vs item 37.** In `src/fuin/asker.py:198–218`, `fuin ask` retries immediately after an on-chain yield failure. If Call 1 is still inside its 125–170 s NEAR AI request, an immediate retry enters the enclave while the record is `pending`, claims attempt 2, and launches a second model call (`retried += 1`, as happened on Round 8 item 37). Waiting past OutLayer's 180 s worker deadline (e.g. `t ≥ 185 s` from submission) before retrying lets 125–170 s calls finish undisturbed with `attempts: 1` and `retried: 0`, even on the existing locked `ask2.fuin.testnet/asker`.

---

## 2. Do 2–6 minute NEAR AI calls still get a `provider_tee` signature?

**Yes.** To test past OutLayer's 180 s cap, we called `https://cloud-api.near.ai/v1/chat/completions` directly (non-streaming, `temperature: 0`, `x-no-aliasing: true`) on `Qwen/Qwen3.8-27B` and fetched `GET /v1/signature/{chat_id}?model=Qwen%2FQwen3.8-27B&signing_algo=ecdsa` immediately on return ([nearai-long-probe.json](nearai-long-probe.json)):

| Call | `max_tokens` | Completion tokens | Wall time | Throughput | Cost | Signature HTTP | `signature_kind` | ECDSA recovery matches attested signer |
|---|---|---|---|---|---|---|---|---|
| Direct 1 (`4761652b…`) | 5,000 | 5,000 (`length`) | **253.34 s** (4 min 13 s) | 19.7 tok/s | $0.00676 | 200 (1.13 s) | **`provider_tee`** | Yes (`0x835ab53d…`, exact `req_sha256`/`resp_sha256`) |
| Direct 2 (`356f615d…`) | 6,000 | 6,000 (`length`) | **320.07 s** (5 min 20 s) | 18.7 tok/s | $0.00811 | 200 (1.13 s) | **`provider_tee`** | Yes (`0x835ab53d…`, exact `req_sha256`/`resp_sha256`) |
| Enclave (`6bX2DcYEq4…` → `7QwTH5cSJk…`) | 4,600 | — (E2EE inside enclave) | **>117.11 s, <170 s** | ~31 tok/s | ≤ $0.00622 | 200 (in enclave) | **`provider_tee`** | Yes (`0x835ab53d…`, verified in enclave & locally) |

Because Direct 2 ran **5 min 20 s** (>300 s) and its signature still fetched cleanly, NEAR AI Cloud's ~5-minute signature cache TTL starts at **response completion**, not request start. NEAR AI Cloud is not the bottleneck for 2–6 minute calls; OutLayer's 180 s cap is.

**Total spike model spend:** `$0.01486` (direct probes) + `≤ $0.01014` (enclave 2,900- and 4,600-token probes at `$1.35/1M` output tokens) = **`≤ $0.025`**.

---

## 3. OutLayer on NEAR mainnet

All mainnet checks were strictly read-only, executed 2026-12-07.

### Contracts, fleet, and live attestation verification

| Check | Mainnet | Testnet |
|---|---|---|
| API | `https://api.outlayer.ai` | `https://testnet-api.outlayer.ai` |
| Main contract | `outlayer.near` (`code_hash`: `8ue47yKMjCL9gxi9Zcv1MRdBf18k9jyjrcCVGcweN265`) | `outlayer.testnet` (`3rBjNMPXbBvDRLKJCAW3hFfYfgeTbSBZ6tGhMagp2JsA`) |
| Register contract | `worker.outlayer.near` (**identical `code_hash`**: `DLJHXTm94Ud1A9c9d9N9Mhz1RVEH15DVAsjjEVkegDDn`) | `worker.outlayer.testnet` (`DLJHXTm94Ud1A9c9d9N9Mhz1RVEH15DVAsjjEVkegDDn`) |
| Live stats (`/public/stats`) | 1,694,238 executions (1,693,193 ok = 99.94%), 653 users | 460,976 executions (449,099 ok = 97.42%), 1,734 users |
| Online workers (`/public/workers`) | 6 (4 executors, 1 keystore, 1 downloader) | 4 (2 executors, 1 keystore, 1 downloader) |
| Approved worker builds | 4 | 28 |
| Public archival RPCs answering historical state at block `224188236` | **2:** `archival-rpc.mainnet.fastnear.com` and `archival-rpc.mainnet.near.org` (both passed `block`, `EXPERIMENTAL_tx_status`, and historical `call_function`) | **1:** `archival-rpc.testnet.fastnear.com` (`archival-rpc.testnet.near.org` is deprecated) |

**End-to-end verification of a real mainnet attestation (`GET https://api.outlayer.ai/attestations/by-request/3000`):**
- Record: `task_id = 1366380`, `block_height = 224188236`, `caller_account_id = allwinner.near`, `transaction_hash = HCg8VWbhtuH8B5pqTru2d4TV355EX5tAQUjpxdjZ2Coc`, `timestamp = 1794471458`.
- `fuin.tee.task_hash_v1(rec)` = `fd9e8e53f747fc957f5e1ee134a579c8a5b746429867fde8d891d214412308b3` — matches `report_data[0..32]` byte for byte (with `report_data[32..64]` all zero).
- `fuin.attestation.verify_quote` (live Intel PCS via `dcap_qvl`): `status = UpToDate`, `advisories = []`, `debug_bit = 0`.
- `worker.outlayer.near.is_measurements_approved(measurements)` queried on `archival-rpc.mainnet.fastnear.com` at `block_height = 224188236`: **`True`** (and `False` at current head after worker rotation).
- `fuin`'s verifier verifies mainnet OutLayer attestations without protocol changes — only network/RPC/contract configuration.

### Live mainnet governance state (discrepancy with docs)

`docs/NON_CUSTODIAL.md:410` and `WORKER_ATTESTATION.md:202` state that `worker.outlayer.near` holds no full-access key and upgrades only via a 72-hour DAO proposal. Live mainnet state on 2026-12-07 shows:

| Account | `FullAccess` keys | `FunctionCall` keys | Governance / owner |
|---|---|---|---|
| `outlayer.near` | **1** | 0 | `governance_id = dao.outlayer.near`, `owner = owner.outlayer.near`, `operator = worker.outlayer.near` |
| `worker.outlayer.near` | **1** (`ed25519:FsjyGtuP4d1LTFAzv1Gm5uBF8P29oZtSG6GAFJrndje7`) | 8 (`ml-dsa-65-hash:…`, scoped to 4 methods on `outlayer.near`) | `governance_id = dao.outlayer.near`, `owner = owner.outlayer.near` |
| `dao.outlayer.near` | **1** | 4 | 3 members (`zavodil.near`, `hos-outlayer.near`, `ek-fastnear.near`), **`get_gov_delay_sec() = 600`** (10 min) |

While `worker.outlayer.near` and `dao.outlayer.near` still carry full-access keys, mainnet removes testnet-reset risk and adds a second archival RPC, but does not remove the OutLayer operator trust assumption already stated in `docs/LIMITS.md`.

---

## 4. Estimated mainnet costs

OutLayer's pricing on `outlayer.near` (`get_pricing` and `https://api.outlayer.ai/public/pricing`) is **identical** to `outlayer.testnet`:

- **On-chain NEAR (`contract/src/lib.rs:834–837, 982–993`):** `0.001 NEAR` base + `0.0001 NEAR / s` (`10^17 yocto/ms`) + `10^-10 NEAR / 1M instructions` (`10^14 yocto/1M instr`), plus NEAR gas (`~0.0008–0.00095 NEAR` for `8–10 Tgas`).
- **HTTPS USD (`API.md`, 6-decimal USDC):** `$0.001` base + `$0.000001 / s` + `$0.000001 / 1M instructions`, **$0 NEAR gas**.
- **NEAR storage staking:** `0.00001 NEAR / byte` (`1 NEAR / 100 KB`).
- **Spot price reference (2026-12-07):** `1 NEAR ≈ $2.76` (CoinGecko `$2.760`, Binance `$2.767`).

### Measured transaction baselines (from live Fuin rounds 6 and 8 + `outlayer.near` views)

| Operation | Measured source | Storage or resources | OutLayer fee | NEAR gas | Total |
|---|---|---|---|---|---|
| Registry WASM deploy (`registry.fuin.testnet`) | `view_code` | 134,882 B | — | ~0.005 NEAR | **1.35 NEAR** locked |
| Registry round (`seal` + 3× `commit` + `close`) | Round 8 (blocks 277361675→277372137) | +712 B (+354 B seal, +358 B 3 commits + close) | — | 0.00117 NEAR | **0.0083 NEAR** ($0.023) |
| Locked asker account + project (`ask2.fuin.testnet`) | `BDkTHEy8…`, `GWLpy16H…`, `get_project` | 100 B acct + project/version (~670 B) | — | 0.0072 NEAR | **~0.015–0.05 NEAR** ($0.04–$0.14) |
| `store_secrets` (`NEARAI_API_KEY` on `outlayer.near`) | `outlayer.near.estimate_storage_cost` | ~433 B | — | ~0.0005 NEAR | **0.0048 NEAR** ($0.013) |
| `tee_score` (96 items) | Round 6 [`EjMXdKmX…`](https://testnet.nearblocks.io/txns/EjMXdKmXTgwGwQ74FRR6gxz2sQih8e9Fu2rAnBdsCawv) | 2.78B instr, 1.87 s | 0.001187 NEAR | 0.000746 NEAR | **0.00193 NEAR** ($0.005) |
| `ground` (40 items) | Round 8 [`BnHVMUcv…`](https://testnet.nearblocks.io/txns/BnHVMUcvdoAhwXutXz4M9uFCzHMpyWhxtPyN6jTZhBXo) | 44.3M instr, 11.13 s | 0.002113 NEAR | 0.000758 NEAR | **0.00287 NEAR** ($0.008) |
| `aggregate` (40 items) | Round 8 [`6T1n2puu…`](https://testnet.nearblocks.io/txns/6T1n2puunywwwFKJB24JFxDX4HNbaux5iq8qr8nRjkTd) | 35.0M instr, 7.16 s | 0.001716 NEAR | 0.000813 NEAR | **0.00253 NEAR** ($0.007) |
| `asked-check` (40 items) | Round 8 [`8TU887US…`](https://testnet.nearblocks.io/txns/8TU887US3wgG5d7n8cPmxWjM98EsupxJDDGjn9qabbPc) | 374.9M instr, 1.29 s | 0.001129 NEAR | 0.000761 NEAR | **0.00189 NEAR** ($0.005) |
| One on-chain `ask` (15 s / 60 s / 94 s) | `2YRJV5ii…` (8.2 s), `WhCitrc7…` (93.8 s) | ~26–28M instr | 0.0025 / 0.0070 / 0.0104 NEAR | ~0.0009 NEAR | **0.0034 / 0.0079 / 0.0113 NEAR** |
| One HTTPS `ask` (15 s / 150 s) | `outlayer.near` USD pricing | ~26–28M instr | $0.00104 / $0.00118 | $0 | **$0.0010–$0.0012** |

### Projected mainnet totals (excluding NEAR AI token spend)

- **One-time setup (`~1.7–2.0 NEAR` ≈ `$4.70–$5.50`):**
  - `registry.fuin.near` (v2 with campaigns, est. 150–170 KB WASM): `~1.5–1.7 NEAR` permanently staked once key-deleted.
  - Locked asker account (`ask.fuin.near`) + `create_project` + key deletion: `0.05 NEAR` funded (`~$0.14`, unrecoverable once locked).
  - Owner `store_secrets` + one-time `keygen` + FastFS WASM upload (`fastfs.io`, ~1 Tgas/chunk): `~0.01 NEAR` (`~$0.03`).
- **Per-round operating cost (3 models, with 1× `ground`):**

| Round type | Size | On-chain NEAR | HTTPS USDC | Approx. USD (at $2.76/NEAR) |
|---|---|---|---|---|
| Zero-reveal `tee-scored-v1` (like Round 6) | 96 items × 3 models | **~0.017 NEAR** | — | **~$0.05** |
| Asked-once `tee-asked-v1`, on-chain asks (like Round 8, avg 15 s/ask) | 40 items × 3 models (120 asks) | **~0.43 NEAR** | — | **~$1.20** |
| Asked-once `tee-asked-v1`, on-chain asks (avg 15 s/ask) | 100 items × 3 models (300 asks) | **~1.05 NEAR** | — | **~$2.90** |
| Asked-once `tee-asked-v1`, on-chain asks (slow 60 s/ask) | 100 items × 3 models (300 asks) | **~2.40 NEAR** | — | **~$6.60** |
| **Hybrid `tee-asked-v1` (HTTPS async asks + on-chain `aggregate`/`asked-check`/`ground`)** | 40 items × 3 models (120 asks, any speed ≤ 170 s) | **~0.025 NEAR** | **~$0.13** | **~$0.20** |
| **Hybrid `tee-asked-v1`** | 100 items × 3 models (300 asks, any speed ≤ 170 s) | **~0.025 NEAR** | **~$0.33** | **~$0.40** |

*Working liquidity note:* each in-flight on-chain `request_execution` attaches `0.1 NEAR` (refunding ~90–98% at settlement), so parallel on-chain asks need `~0.1 NEAR × concurrency` liquid balance.

---

## 5. What this doesn't show

- **Live testnet HTTPS `/call` execution.** Mid-spike, Cloudflare's anycast edge for `testnet-api.outlayer.ai` (`188.114.96.0`/`97.0`) began timing out on TCP connect from this host (after answering `/public/stats`, `/public/workers` and `/public/pricing` earlier in the session; `api.outlayer.ai` on `172.67.154.78`/`104.21.64.184` remained up). HTTPS `"async": true` behaviour, storage sharing, and attestation schema are therefore verified from OutLayer's worker source (`94cd4d1`) and OpenAPI spec, not from a live testnet `/call` round-trip. Before adopting hybrid HTTPS asks in asker v3, run one 1-item testnet rehearsal of `POST /call/ask2.fuin.testnet/asker` (`"async": true`) followed by on-chain `aggregate`.
- **No mainnet write transactions were sent.** Mainnet readiness is verified read-only (contracts, keys, live stats, and cryptographic verification of mainnet request 3000).
- **Only `Qwen/Qwen3.8-27B` was timed.** Other reasoning models may hit different gateway or provider-side limits above 5 minutes.
- **NEAR/USD and OutLayer pricing can change.** `owner.outlayer.near` can update `set_pricing` at any time.

## Implications for Phase 3

1. **§2 (Mainnet registry v2 + campaigns): unblocked.** Mainnet OutLayer is live, matches testnet's attestation format and register bytecode, has two working public archival RPCs, and costs `~$5` one-time plus `$0.05`–`$1.20` per round. Keep the OutLayer operator trust limit in `docs/LIMITS.md` (and note the live full-access keys on `worker.outlayer.near` / `dao.outlayer.near` until removed).
2. **§4 (Asker v3 / async asked-once): split by target latency.**
   - **125–170 s calls (2–3 min):** already solvable without waiting on upstream OutLayer changes — either cleanly via hybrid HTTPS `"async": true` asks (6–35× cheaper, no yield timeouts, full on-chain `aggregate` attestation) or even on existing `ask2.fuin.testnet/asker` by waiting `≥ 185 s` after an on-chain yield timeout before polling `ask` (avoiding the immediate-retry collision seen in Round 8).
   - **>180 s calls (3–6 min):** NEAR AI Cloud handles them and returns `provider_tee` signatures past 5 min 20 s, **but** OutLayer cannot run them until upstream raises `MAX_EXECUTION_SECONDS_CAP` and `MAX_HTTP_TIMEOUT_SECS` above 180 s.
