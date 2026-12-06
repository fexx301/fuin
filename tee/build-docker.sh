#!/usr/bin/env bash
# The canonical TEE scorer build: Linux x86_64 inside a digest-pinned Rust image, so a Mac (under emulation) and a Linux
# machine produce the same bytes. Copies only the sources into the container (no host target/), runs build.sh there,
# and writes dist/fuin-tee.wasm. Prints the sha256 that policy/tee-v2.json pins as "current".
# A Cargo registry cache is staged from /cargo-cache into each container's private /usr/local/cargo/registry (never
# mutating a shared src/ tree across parallel containers) and synced back atomically. Cargo.lock pins every crate
# checksum and build.sh remaps /usr/local/cargo -> /cargo, so the output bytes are identical. Set FUIN_CARGO_CACHE=/path
# to use a host directory (e.g. CI cache), or FUIN_NO_CARGO_CACHE=1 to disable caching.
set -euo pipefail
cd "$(dirname "$0")"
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
out=$(mktemp -d); trap 'rm -rf "$out"' EXIT
docker run --rm --platform linux/amd64 "${cache_args[@]}" -v "$PWD":/src:ro -v "$out":/dist "$IMAGE" bash -c '
  set -e; mkdir -p /fuin-tee /usr/local/cargo/registry
  if [ -d /cargo-cache/registry ]; then
    [ -d /cargo-cache/registry/cache ] && cp -a /cargo-cache/registry/cache /usr/local/cargo/registry/ 2>/dev/null || true
    [ -d /cargo-cache/registry/index ] && cp -a /cargo-cache/registry/index /usr/local/cargo/registry/ 2>/dev/null || true
  fi
  cp -r /src/Cargo.toml /src/Cargo.lock /src/rust-toolchain.toml /src/manifest.json /src/build.sh /src/src /src/tests /fuin-tee/
  cd /fuin-tee && ./build.sh >&2 && cp target/wasm32-wasip2/release/fuin-tee.wasm /dist/fuin-tee.wasm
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
cp "$out/fuin-tee.wasm" dist/fuin-tee.wasm
if command -v sha256sum >/dev/null; then sha256sum dist/fuin-tee.wasm; else shasum -a 256 dist/fuin-tee.wasm; fi
