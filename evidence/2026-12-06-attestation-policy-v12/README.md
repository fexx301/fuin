# Attestation policy v12, 2026-12-06

NEAR redeployed every model Fūin certifies. On Dec 6, live preflight reports for GLM-5.3-flash and Qwen3.8-27B failed with `measurement_unapproved`, before any question could be asked. Published certificates are unaffected: each records the policy version its owner checked.

## What was reviewed

Two `fuin policy-update` runs on Dec 6 proposed the same 12 entries. `fuin policy-update` only proposes a configuration whose evidence holds: the Intel quote, the nonce binding, the RTMR3 event log and NVIDIA's verdict.

| Compose | Models |
|---|---|
| `e4b83d92…` | Qwen3.8-27B, its abliterated LoRA, Qwen3.6-35B, Qwen3-VL-30B, GLM-5.3-flash |
| `d7871cce…` | GLM-5.3-flash |
| `b18b8dbe…`, `e3902667…`, `edabf803…` | DeepSeek-V4.1-Flash-1017 and its abliterated LoRA |

For every new entry:
- **Signers:** the same as in v11, for all seven models.
- **OS:** new, `os_image_hash 3bb7d262…`, with one new set of measurements (MRTD, RTMR0–2). Dstack's own release notes for `Dstack-TEE/meta-dstack` v0.5.15 (tag commit `ee82bd6a`) list `3bb7d262…` as the production `dstack-nvidia-0.5.15` image. The dev flavour, `8ca5a745…`, is not accepted. v11's OS, `91fd5d69…`, is `dstack-nvidia-0.5.12` in the same project's v0.5.12 notes. As in v5, the measurements are recorded from Intel-verified quotes, not recomputed from the image.
- **Quote and GPU:** the Intel quote is UpToDate, and NVIDIA's verdict is true.
- **New images:** each one's SLSA provenance was checked with `gh attestation verify oci://… --owner nearai`.
  - `nearaidev/compose-manager@sha256:ae4332fd…`, `compose-manager-launcher@sha256:69055bd1…` and `compose-manager-otelcol@sha256:ac9b3490…` were built from `nearai/compose-manager`, `refs/heads/master`, commit `77abaec8`.
  - GLM-5.3-flash's deployment trace now shows vLLM (`prod/glm-5.3-flash-vllm-pd2x2.yaml`) in place of SGLang. Its image, `nearaidev/vllm@sha256:b8854fb1…`, was built from `nearai/cvm-compose-files`, `refs/heads/main`, commit `f75831e0`. The weights are `graphistry/GLM-5.3-Flash-W4AFP8`, as in earlier rounds.

Policies only add: every v11 entry is in v12 unchanged.

## End-to-end encryption on the redeployed models

The Nov 5 probe (`evidence/2026-11-05-e2ee-probe/probe.py`) was re-run on Dec 6 on GLM-5.3-flash and Qwen3.8-27B, with only the policy filter skipped. It ran after NEAR AI released E2EE v4 (Inference SDK v0.4.0).
- The question and answer were ciphertext in transit, and the answer decrypted to `42`.
- The `provider_tee` signature over the exact encrypted bytes recovered to the attested signer.

The field-level scheme Fūin uses (request template v3) still works.

## After accepting it

- `owner.ATTESTATION_POLICY` points at `policy/attestation-v12.json`.
- A live preflight check accepts the models Fūin's rounds use.
- The published certificates still VERIFY, and the tests pass.
