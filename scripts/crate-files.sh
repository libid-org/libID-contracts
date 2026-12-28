#!/usr/bin/env bash
# Lays the files that rust/contracts/build.rs makes beside the crate's Cargo.toml, where
# `cargo package` takes them: rust/contracts/{artifacts,artifacts-testing,abi}. All
# three are gitignored. Run it before packaging libid-contracts, and nowhere else: a
# build in the repository makes its own.
#
# Requires cargo, jq and what build.rs asks for.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../rust"
# What ships is compiled from none: this takes away what earlier builds left forge to go on from.
cargo clean --locked -p libid-contracts
out=$(cargo build --locked -p libid-contracts --message-format=json-render-diagnostics |
    jq -r 'select(.reason == "build-script-executed")
        | select(.package_id | contains("libid-contracts") or contains("/rust/contracts#"))
        | .out_dir')
[[ -d "$out/artifacts" ]] || { echo "the build of libid-contracts left no artifacts" >&2; exit 1; }
for folder in artifacts artifacts-testing abi; do
    rm -rf "contracts/$folder"
    cp -R "$out/$folder" "contracts/$folder"
done
echo "==> $(find contracts/artifacts contracts/artifacts-testing contracts/abi -name '*.json' | wc -l | tr -d ' ') files beside the crate"
