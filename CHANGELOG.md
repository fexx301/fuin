# Changelog

## 1.5.1 (2026-12-08)

- **`fuin ask` waits before retrying a failed ask.** OutLayer can keep running an ask for up to 180 s after NEAR's ~125 s window reports failure. A retry sent sooner found the item still pending and made a second model call (round 8, item 37). The retry now waits until 185 s after the failed ask was sent, so it reads the enclave's finished answer instead. Found by the OutLayer spike (`evidence/2026-12-07-outlayer-spike/`).
- **Repository tooling (not in the package):** `scripts/pin_nras_keys.py` pins the NVIDIA key a new archive was signed with, only if NVIDIA's live key set lists it and the archived token verifies under it. `scripts/release_policy.sh` now also releases newly pinned keys.

## 1.5.0 (2026-12-08)

Every published certificate gives the same verdict as before, and every tamper fixture is refused for the same reason. Design: `docs/design/phase3.md`.

- **Certificate v2: archival evidence.**
  - `fuin archive` captures the evidence a verifier fetches live: Intel's TDX collateral, NVIDIA's signed GPU verdict, the deployment compose files and the SLSA build-provenance bundles. It writes them to a `<cert>.archival.json` sidecar, or with `--embed` into a `version: 2` certificate.
  - `fuin verify --archival` checks a certificate from that evidence alone, and prints **VERIFIED (archival, evidence as of T)**. That means the evidence was valid at time T; revocations after T aren't reflected.
  - Normal mode stays live. It falls back to archival evidence only when a service is unreachable, never when it answers with a rejection.
  - NVIDIA's signing keys come only from the reviewed `policy/nras-jwks.json`, never from a certificate. A token signed by a key that isn't pinned yet is CAN'T CERTIFY `nras_key_unapproved`; NVIDIA rotates keys daily, and `fuin archive` warns and prints the key to review.
  - Archival evidence doesn't cover NEAR chain history; see LIMITS.md.
  - The 23 published certificates stay byte-identical, with sidecars beside them. Four new tamper fixtures cover a forged NVIDIA key set, edited collateral, an edited compose file and a swapped SLSA bundle.
  - Works in the browser verifier too.
- **Gist hosting without the `gh` CLI:** `--host gist` uses GitHub's REST API. The token comes from `FUIN_GIST_TOKEN` or `GITHUB_TOKEN`, falling back to `gh auth token`, and is never logged.
- **OutLayer spike** (`evidence/2026-12-07-outlayer-spike/`):
  - Execution past NEAR's ~125 s window works up to OutLayer's 180 s cap.
  - NEAR AI signs 4–5 minute calls.
  - OutLayer runs on mainnet with the same attestation model.
  - Costs are estimated for mainnet rounds.

## 1.4.0 (2026-12-06)

No change to the protocol, the certificate format or any verdict: every published certificate gives the same result, and the 39 tamper fixtures are refused for the same reasons.

- **Faster verification:** `fuin verify --workers N` verifies certificates in parallel in one process. It shares a pooled HTTP connection, Intel collateral cached by platform (every quote is still checked by `dcap_qvl`), compose files cached by commit and checked against their hashes, and coincurve for signature recovery. The independent network checks run in parallel; a refusal from any of them still wins over an outage or an error in another. Measured: 23 certificates in 410 s with 4 workers, against about 60 s per certificate before.
- **Testnet RPC:** NEAR's `archival-rpc.testnet.near.org` is deprecated and only answers with a rate-limit error, so it is no longer a fallback. The verifiers retry FastNEAR's archival endpoint with backoff and honour `Retry-After`. If retries run out, the verdict is CAN'T CERTIFY `evidence_unavailable`, never a refusal. `FUIN_TESTNET_RPC` still overrides the endpoint.
- **Owner workflow:**
  - `fuin ask-setup` stores the owner's NEAR AI key for the locked asker, replacing `scripts/store_asker_secret.py`; the key is encrypted on the owner's machine.
  - Run results go to an append-only journal instead of rewriting `state.json` for each item, and replaying the journal after a crash is safe.
  - `private/` is written with owner-only permissions (0600 files, 0700 directories).
  - Round locks work on Windows.
  - Inference reuses HTTP connections.
- **Page:** each certificate loads when you select it, so the page starts with about 100 KB instead of 1.7 MB. Verification runs in a Web Worker, and Intel collateral and compose files are cached across certificates.
- **CI:** a fast workflow on every push and pull request (Python tests, leak guard, Rust tests, offline browser parity). The full re-verification runs as parallel jobs with cached Docker WASM builds (about 11 minutes, was 30–45), and those builds still match the pinned scorer and askers byte for byte.

## 1.3.1 (2026-12-06)

- **Attestation policy v12:** accepts NEAR's Dec 2026 redeployment of all seven models onto the dstack OS 0.5.15 (same signers; new images have verified build provenance). Published certificates were never affected. Review: `evidence/2026-12-06-attestation-policy-v12/`.

## 1.3.0 (2026-11-12)

- **Round 8:** a counted asked-once round on the second, locked asker: 40 new private questions, three models (DeepSeek-V4.1-Flash 18, GLM-5.3-flash 16, Qwen3.6-35B 7), end-to-end encrypted, answer keys 40/40 in their cited lines. The published results are now eight rounds, 23 certificates and 2,422 answers. Evidence: `evidence/2026-11-12-round-near-dev-40-r8/`.
- **Attestation policy v11:** accepts the deployment NEAR rolled out to GLM-5.3-flash on Nov 12 (same signer and OS). Published certificates were never affected. Review: `evidence/2026-11-12-attestation-policy-v11/`.
- **`fuin check --ask`** knows that GLM-5.3-flash and Qwen3.6-35B finished an asked-once round at 4,096 tokens; a cap that was never measured is a warning, not a refusal.
- **README:** corrections from blind review 5 (`evidence/2026-11-12-blind-review-5/`), including what predates the Nov 1 start.

## 1.2.2 (2026-11-12)

- **TEE rounds delete their secret gist on an older GitHub CLI.** `gh` 2.45.0 (Ubuntu 24.04) has no `gist delete --yes`, so each `tee-score` left its ciphertext gist on the owner's account. The delete now retries without the flag, and closes stdin so a prompt fails instead of hanging. Reported and fixed by pilot user zkasuran in pull request #2.
- **Evidence:** a second outside run of the pilot kit, `evidence/2026-11-11-agriculture-pilot/`, with its own stated limits.

## 1.2.1 (2026-11-11)

Two corrections to `--max-spend`, both found by a reviewer:

- **A killed run no longer forgets a call.** Each call is noted in the round's saved state before it is sent. A run that starts and finds one records it as a failed attempt ("interrupted"), counts it at its bound, and the certificate's failed-attempt count includes it.
- **Settlement records the actual cost in full**, also when it is more than was held; later calls are refused if that passes the limit.

This changes every `fuin run`, with or without a limit: a run interrupted mid-call (Ctrl-C included) now adds one failed attempt per lost call to the certificate's owner-reported count.

Evidence: `evidence/2026-11-11-cost-limit/`.

## 1.2.0 (2026-11-11)

- **Cost bound:** `fuin check` and `fuin evaluate` print, before a seal, the most the model calls can cost at NEAR AI's catalog prices, with chain and enclave fees on their own line. A bound, not a forecast.
- **`--max-spend USD`** on `fuin evaluate`, `run` and `ask`: stops before a call could take the round's spend past the limit, counting calls in flight and failed calls at their bound, and leaves the round resumable. With a limit set and no readable price, nothing is sent.
- **`fuin cost --id ID`:** the tokens a round's signed answers used, with dollars computed at the current catalog price. Evidence: `evidence/2026-11-11-cost-limit/`.
- **README:** a short "Next" section for what isn't built.

## 1.1.0 (2026-11-11)

- **`fuin evaluate`:** one guided, resumable command for a whole round: check, an explanation of the chosen kind of round, seal, run or ask, commit, close, score, certificates, verify. It runs the step `fuin status` names, so the two can't disagree. Evidence: `evidence/2026-11-11-guided-command/`.
- **`fuin check --ask` / `--host`:** catches a missing asker key, a model or token cap that doesn't fit the asker's time limit (only where measured; anything else is a warning), and a GitHub CLI that isn't signed in.
- **`fuin report`:** a shareable HTML and JSON report for your certificates, with 95% intervals, what is and isn't comparable, and no private question. Evidence: `evidence/2026-11-11-report/`.
- **Pilot kit:** `PILOT.md` uses `fuin evaluate` and `fuin report`, and its report form asks for interventions, failures, the decision the result supported and a description of the benchmark.
- **`scripts/store_asker_secret.py --owner`:** an owner other than `fuin.testnet` can store a key for the asker's project (not yet tried by a second account).
- **Page:** a light theme and a switch in the nav; dark stays the default.
- The verifier and the certificate format are unchanged.

## 1.0.3 (2026-11-11)

- **Asker v2:** a second locked asker (`edb89964…` in `ask2.fuin.testnet/asker`) counts every attempt when asks of one item overlap, time out or restart. New asked-once rounds seal it. Round 7 is unchanged and verifies against the first asker. Evidence: `evidence/2026-11-11-asker-v2/`.
- **Limits:** the overlap sentence of the asked-once limit prints only for the first asker.

## 1.0.2 (2026-11-11)

- **Interruptions:** `fuin seal`, `commit`, `close` and `ask` can be run again after being interrupted at any point. Each transaction is signed and its hash saved before it is sent, so a receipt can't be lost and a commit can't be published twice. Live rehearsal: `evidence/2026-11-11-interruption-rehearsal/`.
- **Asked-once rounds in the CLI:** `fuin show` no longer crashes on an asked-once certificate, and `fuin status` guides such a round with `fuin ask`, not `fuin run`.
- **Wording:** answer-key and asked-once claims carry their limits beside them.

## 1.0.1 (2026-11-11)

- **Attestation policy v10:** accepts the deployments NEAR rolled out to its model CVMs between Nov 8 and Nov 11, so new rounds pass preflight again. Published certificates were never affected. Review: `evidence/2026-11-11-attestation-policy-v10/`.
- **Limits:** zero-reveal and asked-once rounds print the right limits (the re-ask limit was missing from rounds 4–6), and the asked-once limit states that overlapping asks could undercount retries. From blind review 4: `evidence/2026-11-10-blind-review-4/`.
- **Fixture check:** retries when NEAR AI's model catalog doesn't answer.

## 1.0.0 (2026-11-11)

The first public release, built at NEAR HACKATHON.

**What it does.** Fūin publishes a private benchmark result that anyone can check without an account and without the test set:
- the questions are sealed on NEAR before any model runs;
- every answer carries a signature from the model's attested TEE key on NEAR AI Cloud;
- every answer is scored inside a TEE on OutLayer.

**Three kinds of round:**
- **sampled:** a future NEAR block picks the questions to reveal;
- **TEE-scored:** nothing is revealed;
- **asked once:** a TEE in a locked OutLayer project asks each question itself, after the seal, keeps one answer per question and counts any retry, so nobody can quietly re-ask within a round.

**Also in this release:**
- **End-to-end encryption:** questions and answers can stay encrypted between the owner and the model's TEE, so NEAR's gateway never sees them.
- **Answer keys:** each key is checked inside a TEE against the docs line it cites.
- **Two verifiers that must agree:** the `fuin verify` command and a browser verifier. Both give three outcomes: VERIFIED, REFUSED with a reason code, or CAN'T CERTIFY when evidence is missing or a service is down.
- **Reproducible builds:** the TEE scorer and the asker (Docker), with their hashes pinned in `policy/tee-v2.json`.
- **Seven verified rounds:** 20 certificates, 2,302 TEE-checked answers, seven models, and 39 tamper fixtures.
- **For owners:** `fuin check`, `fuin status`, `fuin policy-update`, a GitHub Action, and `pip install fuin`.
- **Hardened after an external review** (`evidence/2026-11-08-external-review/`): stricter suite and evidence form checks, a pinned deployment trace, NVIDIA verdict tokens verified, and the browser verifier aligned with the command line.
