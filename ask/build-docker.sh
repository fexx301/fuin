#!/usr/bin/env bash
# The canonical asker build: Linux x86_64 in the same digest-pinned Rust image as tee/build-docker.sh, so any host with
# Docker gets the same bytes. Copies only sources (ask/ and the scorer library it depends on), writes dist/fuin-ask.wasm
# (or dist/fuin-ask-<commit>.wasm when a commit is passed, so parallel builds never overwrite each other) and prints
# the sha256 that policy/tee-v2.json pins under "askers".
# With a commit (ask/build-docker.sh COMMIT), builds ask/ and tee/ exactly as they were at that commit: the asker in its
# locked project was built from a fixed commit and can never change, while the scorer library it shares keeps moving.
# Set FUIN_CARGO_CACHE=/path/to/dir to share a host Cargo registry cache, or FUIN_NO_CARGO_CACHE=1 to disable caching.
set -euo pipefail
cd "$(dirname "$0")"
src="$PWD/.."
commit="${1:-}"
out=$(mktemp -d)
cleanup() { rm -rf "$out" ${tmp_src:+"$tmp_src"}; }
trap cleanup EXIT
if [ -n "$commit" ]; then
  tmp_src=$(mktemp -d)
  src="$tmp_src"
  git -C .. archive "$commit" ask tee | tar -x -C "$src"
fi
IMAGE="rust@sha256:e14e87345b4d5964ddcc3491d27ee046a0f23820f340c3c1e24da6880141f7c0"  # rust:1.95.0-slim, linux/amd64
mkdir -p dist
cache_args=()
if [ "${FUIN_NO_CARGO_CACHE:-0}" != "1" ]; then
  if [ -n "${FUIN_CARGO_CACHE:-}" ]; then
    mkdir -p "$FUIN_CARGO_CACHE/registry/cache" "$FUIN_CARGO_CACHE/registry/index"
    cache_args=(-v "$FUIN_CARGO_CACHE:/cargo-cache")
  else
    cache_args=(-v fuin-cargo-cache:/cargo-cache)
  fi
fi
docker run --rm --platform linux/amd64 "${cache_args[@]}" -v "$src":/src:ro -v "$out":/dist "$IMAGE" bash -c '
  set -e; mkdir -p /b/tee /b/ask /usr/local/cargo/registry
  if [ -d /cargo-cache/registry ]; then
    [ -d /cargo-cache/registry/cache ] && cp -a /cargo-cache/registry/cache /usr/local/cargo/registry/ 2>/dev/null || true
    [ -d /cargo-cache/registry/index ] && cp -a /cargo-cache/registry/index /usr/local/cargo/registry/ 2>/dev/null || true
  fi
  cp -r /src/tee/Cargo.toml /src/tee/Cargo.lock /src/tee/rust-toolchain.toml /src/tee/manifest.json /src/tee/src /b/tee/
  cp -r /src/ask/Cargo.toml /src/ask/Cargo.lock /src/ask/rust-toolchain.toml /src/ask/manifest.json /src/ask/build.sh /src/ask/src /b/ask/
  cd /b/ask && ./build.sh >&2 && cp target/wasm32-wasip2/release/fuin-ask.wasm /dist/fuin-ask.wasm
  if [ -d /cargo-cache ]; then
    for sub in cache index; do
      [ -d "/usr/local/cargo/registry/$sub" ] || continue
      (cd "/usr/local/cargo/registry/$sub" && find . -type f) | while read -r rel; do
        dst="/cargo-cache/registry/$sub/$rel"
        [ -e "$dst" ] && continue
        mkdir -p "$(dirname "$dst")"
        cp "/usr/local/cargo/registry/$sub/$rel" "$dst.$$" 2>/dev/null && mv -n "$dst.$$" "$dst" 2>/dev/null || rm -f "$dst.$$"
      done
    done
  fi'
dest="dist/fuin-ask${commit:+-$commit}.wasm"
cp "$out/fuin-ask.wasm" "$dest"
if command -v sha256sum >/dev/null; then sha256sum "$dest"; else shasum -a 256 "$dest"; fi
