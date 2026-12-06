# Phase 3 design: agreed scope

Agreed 2026-12-06. Starting point: the Phase 3 draft for owner review (certificate v2, mainnet registry v2 and campaigns, signed policy bundles, asker v3, richer scorers, async asked-once, native signing, hosted services). This version records what was decided for each item and the design changes required. Nothing here is built yet.

Rules that apply to every item:
- Every published certificate keeps its verdict.
- Every new policy entry is reviewed by a person. Nothing is accepted by rule.
- A hosted service can cause an outage (CAN'T CERTIFY `evidence_unavailable`). It can never produce VERIFIED or expose a question.
- Mainnet use, creating locked accounts and deleting keys each need the owner's explicit yes at the time.

## Decisions

| # | Item | Decision |
|---|---|---|
| 1 | Certificate v2 (archival evidence) | **Build first**, with the changes in §1 |
| 2 | Mainnet registry v2 and campaigns | **Not yet**: first answer the OutLayer mainnet question (§2) |
| 3 | Signed policy bundles, `fuin policy sync` | **No for now**: script the patch release instead (§3) |
| 4 | Asker v3 and async asked-once | **One-day spike only** on OutLayer async execution (§4) |
| 5 | Scorer v3 (mcq, regex, json_exact, numeric_rel, set_exact) | **Wait** until a real test set asks for specific types |
| 6 | Native NEAR signing; direct GitHub gist API | **Gist REST API: build. Native signing: no for now** (§5) |
| 7 | Hosted services | NVIDIA relay **later**; ciphertext drop **no**; static badges **later** |

## 1. Certificate v2: archival evidence

**Goal.** A certificate keeps verifying when a live service it depends on changes or disappears: Intel PCS, NVIDIA NRAS, GitHub-hosted compose files, Docker Hub and Sigstore provenance.

**Format.** `version: 2` adds an optional `archival` block. A v1 verifier keeps reading v1 certificates unchanged. Everything in the block is verified; nothing in it is trusted on its own.
- `tdx_collaterals`: Intel's signed TCB Info, QE Identity, CRLs and CA chain, keyed by `(quote_type, fmspc, ca)` and stored without the quote-specific PCK chain. Each signature chains to Intel's root CA, pinned in the verifier.
- `nras`: NVIDIA's signed EAT token (ES384), bound to the preflight nonce, with its fetch time. **NVIDIA's signing keys come from the verifier's own pinned policy (`policy/nras-jwks.json`, append-only, human-reviewed), never from the certificate.** A certificate that carries its own key set would verify itself.
- `compose_files`: content keyed by `(repo, commit, path)`, checked against the `file_sha256` in the compose-manager quote.
- `slsa_bundles`: Sigstore bundles keyed by image digest, checked against the pinned `policy/sigstore-trusted-root.json`.

**Verdict semantics.**
- `fuin verify` checks live by default. It uses archival evidence only for a service that is unavailable, or for every service when `--archival` is passed.
- A verdict that relies on archival evidence prints as **VERIFIED (archival, evidence as of T)**. Its meaning: the evidence was valid at time T, and any revocation after T (for example an Intel TCB recovery, or a GPU certificate revoked later) is not reflected.
- NVIDIA tokens expire, so the archival path judges a token's validity at its fetch time T. The certificate prints this rule as a limit.
- Tampered archival evidence is REFUSED.

**Published certificates.** The 23 published certificates stay byte-identical, because their hashes are cited in the README and evidence notes. Their archival evidence goes in a sidecar file next to each one (`<cert>.archival.json`), checked the same way.

**Out of scope here.**
- **NEAR history.** Certificate v2 doesn't make certificates survive a testnet reset or the loss of the one public archival RPC. NEAR light-client proofs need a trusted starting block and are a separate design. The durable answer for NEAR history depends on §2.
- **OutLayer worker approvals** at the execution block also come from NEAR state, so the same limit applies.

LIMITS.md says both plainly.

**Acceptance.**
- All 23 certificates VERIFIED, live and with `--archival`, from sidecars.
- New tamper fixtures for each archival field, each REFUSED: a forged NVIDIA key set, edited collateral, an edited compose file, a swapped SLSA bundle.
- Browser parity, and a check in a real browser.

## 2. Mainnet registry v2 and campaigns: gated on OutLayer

The TEE evidence (scorer, asker, worker approvals) comes from OutLayer on testnet. A mainnet registry alone moves only one of the chain dependencies. **Before any registry v2 work, answer:**
1. Does OutLayer run on mainnet, with the same attestation and worker-approval model?
2. What would a round cost on mainnet: registry storage, OutLayer executions, locked project accounts?

If the answers support it, the next step is a testnet rehearsal (`registry-v2.fuin.testnet`). The design for it:
- A NEP-330 reproducible build that reproduces on Linux x86_64 and macOS arm64.
- NEP-297 events.
- Higher caps: `MAX_MODELS` 64, `MAX_RUNS` 256.
- Campaigns: `create_campaign`, `seal(..., campaign_id)` and `close_campaign`, with every round in a campaign shown on its certificates.

Mainnet comes after that, from a mainnet account the owner creates, with a separate yes before deploying and another before deleting keys. Registry v1 (`registry.fuin.testnet`) stays pinned forever.

**Campaign limit.** A campaign removes cross-round cherry-picking only for rounds sealed inside it. An owner can choose not to use one, so the LIMITS.md sentence about separate rounds stays true for rounds outside a campaign.

## 3. Policy distribution: script the release, not signed bundles

A signed bundle makes whoever holds the signing key able to approve any deployment for every user who syncs. That is a new single point of trust. Today a policy change needs a reviewed commit plus a PyPI release that passed CI; 1.3.1 (policy v12) took about 45 minutes end to end.

Instead, add `scripts/release_policy.sh`:
1. Check the reviewed policy file is in place.
2. Bump the patch version and write the CHANGELOG line.
3. Run the tests, push, and dispatch the re-verify.
4. Print the tag command for the owner's yes.

Signed bundles get revisited once outside users run rounds often enough for release latency to matter.

## 4. Asker v3 and async asked-once: spike first

**Spike (one day, testnet).**
- Can OutLayer run an attested execution without holding NEAR's ~125 s yield window open, for example through a detached execution or a callback?
- If it can: does an enclave-made NEAR AI call of 2–6 minutes still return a `provider_tee` signature?

The findings go in an evidence note.

**Asker v3 itself waits** until a real owner's set needs it: more than about 40 items, or reasoning models that exceed the yield window. It needs a new locked project and a key deletion. The draft's design stands as the starting point:
- Per-item Merkle-proof payloads.
- The seal block hash bound into the record key, which removes the separate asked-check.
- `fuin ask --parallel`.

## 5. Owner tooling

- **Gist host via the GitHub REST API:** build. Use `POST /gists` (secret) and `DELETE /gists/{id}`, with the token taken from `FUIN_GIST_TOKEN` or `GITHUB_TOKEN`, falling back to `gh auth token`. The token is never logged. The behaviour of `--host gist` stays the same, and the deletion retries are kept.
- **Native NEAR signing:** not now. It would read private keys from the keychain and `~/.near-credentials`, and parse their formats. That's a real risk for a modest convenience. `near-cli-rs` stays.

## 6. Hosted services

- **NVIDIA NRAS CORS relay:** later. It would upgrade browser checks of uploaded certificates from PARTIAL to fully checked, but it needs a hosting account and someone to operate it.
- **Ephemeral ciphertext drop:** no. FastFS and gist cover hosting, and asker v3 would remove most of the need.
- **Badges:** later, and static only (generated by the CLI, committed next to certificates).

## Order of work

1. Certificate v2 with sidecars for the published certificates (§1).
2. The gist host via the REST API (§5).
3. The OutLayer spike (§4), which also answers §2's first question as far as testnet can.

Everything else waits for a real owner's test set or for the mainnet answers.
