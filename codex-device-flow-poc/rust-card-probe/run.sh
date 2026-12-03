#!/usr/bin/env bash
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
python3 -B "$here/prepare_upstream.py" >&2
cargo build --quiet --manifest-path "$here/Cargo.toml"

mkdir -p "$here/../runs"
report=$(mktemp "$here/../runs/rust-device-probe-XXXXXXXX.json")
printf 'Probe report: %s\n' "$report" >&2
cargo run --quiet --manifest-path "$here/Cargo.toml" | tee "$report"
