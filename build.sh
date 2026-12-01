#!/usr/bin/env bash
# Build pr0quant locally and place the binary in bin/.
#
#   ./build.sh                    release build for this machine  -> bin/pr0quant
#   ./build.sh --debug            debug build                     -> bin/pr0quant
#   ./build.sh --target <triple>  cross build (target must be installed with rustup,
#                                 plus a linker for it)           -> bin/pr0quant-<triple>
#   ./build.sh --test             run cargo test before building
#   ./build.sh --clean            remove bin/ and cargo's target/ first
#
# Requires: cargo (https://rustup.rs). At runtime, the OpenSSH fallback backend also needs
# `ssh` and, for password logins, `sshpass` on PATH.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

profile=release; target=""; run_tests=0; clean=0
while [ $# -gt 0 ]; do
  case "$1" in
    --debug) profile=debug ;;
    --release) profile=release ;;
    --target) target="${2:?--target needs a triple}"; shift ;;
    --target=*) target="${1#--target=}" ;;
    --test) run_tests=1 ;;
    --clean) clean=1 ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
  esac
  shift
done

command -v cargo >/dev/null || { echo "cargo not found; install Rust from https://rustup.rs" >&2; exit 1; }

if [ "$clean" = 1 ]; then
  echo "cleaning bin/ and target/"
  rm -rf bin
  cargo clean
fi

if [ "$run_tests" = 1 ]; then
  echo "running tests"
  cargo test --locked
fi

args=(build --locked)
[ "$profile" = release ] && args+=(--release)
[ -n "$target" ] && args+=(--target "$target")
echo "cargo ${args[*]}"
cargo "${args[@]}"

src="target"; [ -n "$target" ] && src="$src/$target"; src="$src/$profile/pr0quant"
case "${target:-$(rustc -vV | sed -n 's/^host: //p')}" in *windows*) src="$src.exe"; exe=".exe" ;; *) exe="" ;; esac
dst="bin/pr0quant${target:+-$target}$exe"

mkdir -p bin
# Copy to a new file and rename: overwriting a binary in place makes macOS kill it (stale code signature cache).
cp "$src" "$dst.tmp.$$"
chmod 755 "$dst.tmp.$$"
mv -f "$dst.tmp.$$" "$dst"
echo "built $dst ($("$ROOT/$dst" --version 2>/dev/null || echo "$profile${target:+, $target}"))"
