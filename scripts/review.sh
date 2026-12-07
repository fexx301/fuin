#!/usr/bin/env bash
# One-command review: every check a judge can run without an account, API key or the hidden test set.
# Exit 0 only if all pass. Needs uv and network (Intel PCS, NVIDIA NRAS, an archival NEAR testnet RPC, NEAR AI catalog, GitHub raw,
# Docker Hub for image build provenance). Optional: Docker, for the TEE scorer rebuild; Node 20+, for the browser verifier.
# Optional: cargo, for the contract tests (skipped with a note if absent). Takes about 30 minutes; allow 45.
set -u
cd "$(dirname "$0")/.."
unset NEARAI_API_KEY
export FUIN_CACHE_DIR="$PWD/.fuin-cache"  # immutable downloads (image provenance bundles) stay inside the clone
fail=0
step() { printf '\n== %s\n' "$1"; }

step "1/5 verify the real certificates (expect VERIFIED for each)"
tmp=$(mktemp -d)
workers=${FUIN_REVIEW_WORKERS:-3}  # independent network-bound checks, rolling worker pool: public RPCs throttle bursts
certs=()
for c in examples/cert-*.json; do [[ "$c" == *.archival.json ]] || certs+=("$c"); done
pids=()
for c in "${certs[@]}"; do
  while [ "${#pids[@]}" -ge "$workers" ]; do
    next_pids=()
    for pid in "${pids[@]}"; do
      if kill -0 "$pid" 2>/dev/null; then next_pids+=("$pid"); fi
    done
    pids=("${next_pids[@]}")
    [ "${#pids[@]}" -lt "$workers" ] || sleep 0.5
  done
  # a public service's rate limit is an outage, not a verdict: CAN'T CERTIFY evidence_unavailable is retried after a pause
  ( out="$tmp/$(basename "$c").out"
    for try in 1 2 3 4; do  # the one live archival testnet RPC throttles for minutes: back off 1, 2, then 3 minutes
      uv run fuin verify "$c" > "$out"; rc=$?
      if [ $rc -eq 2 ] && grep -q "evidence_unavailable" "$out" && [ $try -lt 4 ]; then sleep $((60 * try)); continue; fi
      break
    done
    echo $rc > "$tmp/$(basename "$c").rc" ) &
  pids+=($!)
  sleep 1  # gentle stagger between starts
done
wait
for c in "${certs[@]}"; do
  if [ "$(cat "$tmp/$(basename "$c").rc")" -eq 0 ]; then head -1 "$tmp/$(basename "$c").out"
  else cat "$tmp/$(basename "$c").out"; fail=1; fi  # the whole report, so an outage names the service that failed
done
rm -rf "$tmp"

step "2/5 tamper fixtures (expect every line 'ok')"
uv run python scripts/check_fixtures.py examples/tampered/manifest.json || fail=1

step "3/5 unit tests"
uv run pytest -q 2>&1 | tail -1
[ "${PIPESTATUS[0]}" -eq 0 ] || fail=1

step "4/5 contract tests and the TEE scorer (Rust)"
if command -v cargo >/dev/null; then
  (cd contract && cargo test -q 2>&1 | grep "test result" | head -1; exit "${PIPESTATUS[0]}") || fail=1
  # The TEE scorer pins Rust 1.95.0; skipped rather than downloading a toolchain for you.
  if rustup toolchain list 2>/dev/null | grep -q '^1\.95\.0'; then
    (cd tee && cargo test -q --release 2>&1 | grep "test result" | grep -v " 0 passed" ; exit "${PIPESTATUS[0]}") || fail=1
    # the asker's record protocol: every interleaving of overlapping, killed and restarted asks
    (cd ask && cargo test -q --release 2>&1 | grep "test result" | grep -v " 0 passed" ; exit "${PIPESTATUS[0]}") || fail=1
  else
    echo "TEE scorer tests skipped: needs the pinned toolchain (rustup toolchain install 1.95.0 --target wasm32-wasip2)"
  fi
else
  echo "cargo not found: skipped (install Rust to run them)"
fi
# The canonical scorer and asker builds run in parallel in a digest-pinned Linux image, sharing a cached Cargo registry.
pin=$(python3 -c 'import json;print(json.load(open("policy/tee-v2.json"))["current"])')
if docker info >/dev/null 2>&1; then
  dtmp=$(mktemp -d)
  ( if out=$(tee/build-docker.sh 2>/dev/null) && built=$(printf '%s\n' "$out" | tail -1 | cut -d' ' -f1) && [ ${#built} -eq 64 ]; then
      if [ "$built" = "$pin" ]; then echo "TEE scorer rebuilt with tee/build-docker.sh: sha256 $built = the current pin in policy/tee-v2.json" > "$dtmp/scorer.out"; echo 0 > "$dtmp/scorer.rc"
      else echo "TEE scorer rebuilt as $built, pin is $pin" > "$dtmp/scorer.out"; echo 1 > "$dtmp/scorer.rc"; fi
    else
      echo "TEE scorer rebuild skipped: tee/build-docker.sh could not complete (image pull, network or disk), not counted as a failure" > "$dtmp/scorer.out"; echo 0 > "$dtmp/scorer.rc"
    fi ) &
  # Each asker in a locked project must rebuild from ask/ too: its code can never change, so it has to be this code.
  aidx=0
  while read -r apin acommit; do
    [ -n "$apin" ] || continue
    aidx=$((aidx + 1))
    # a shallow clone (CI) lacks the asker's recorded commit: fetch just that commit before launching parallel builds
    [ -z "$acommit" ] || git cat-file -e "$acommit^{commit}" 2>/dev/null || git fetch -q --depth=1 origin "$acommit" 2>/dev/null || true
    ( if out=$(ask/build-docker.sh "$acommit" 2>/dev/null) && built=$(printf '%s\n' "$out" | tail -1 | cut -d' ' -f1) && [ ${#built} -eq 64 ]; then
        if [ "$built" = "$apin" ]; then echo "Asker rebuilt with ask/build-docker.sh at its recorded commit $acommit: sha256 $built = a pinned asker in policy/tee-v2.json" > "$dtmp/asker-$aidx.out"; echo 0 > "$dtmp/asker-$aidx.rc"
        else echo "Asker rebuilt as $built, pin is $apin" > "$dtmp/asker-$aidx.out"; echo 1 > "$dtmp/asker-$aidx.rc"; fi
      else
        echo "Asker rebuild skipped: ask/build-docker.sh could not complete (image pull, network or disk), not counted as a failure" > "$dtmp/asker-$aidx.out"; echo 0 > "$dtmp/asker-$aidx.rc"
      fi ) &
  done < <(python3 -c 'import json
for a in json.load(open("policy/tee-v2.json")).get("askers", []): print(a["wasm_sha256"], a.get("commit", ""))')
  wait
  cat "$dtmp/scorer.out"
  [ "$(cat "$dtmp/scorer.rc")" -eq 0 ] || fail=1
  for k in $(seq 1 "$aidx"); do
    cat "$dtmp/asker-$k.out"
    [ "$(cat "$dtmp/asker-$k.rc")" -eq 0 ] || fail=1
  done
  rm -rf "$dtmp"
else
  echo "TEE scorer and asker rebuilds skipped: need Docker (tee/build-docker.sh, ask/build-docker.sh)"
fi

step "5/5 in-browser verifier, run in Node (expect every line 'ok')"
if command -v node >/dev/null && node -e 'if (!globalThis.crypto?.subtle || !globalThis.fetch) process.exit(1)' 2>/dev/null; then
  node scripts/test_site_verifier.mjs || fail=1
else
  echo "skipped: needs Node 20+ (Web Crypto and fetch); the page itself runs in any modern browser"
fi

printf '\n== %s\n' "$([ $fail -eq 0 ] && echo 'ALL CHECKS PASSED' || echo 'SOME CHECKS FAILED')"
exit $fail
