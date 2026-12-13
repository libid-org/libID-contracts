#!/usr/bin/env bash
# Publish the three crates to crates.io, in dependency order, from the files
# the token-free build job vendored and packaged.
#
#   publish-crates.sh check <version> <plan> <built>  no token; writes <plan>
#   publish-crates.sh publish <version> <plan>        CARGO_REGISTRY_TOKEN set
#
# `check` packages the crates with `cargo package --no-verify --locked` and,
# per crate:
#   - refuses unless the .crate equals the one the build job packaged, in
#     <built>, byte for byte;
#   - reads <version> from the sparse index:
#     - absent (the crate 404s, or lists no such version): the crate goes
#       into <plan>, one name per line;
#     - present with a `cksum` equal to the .crate's sha256: skipped, so a
#       re-run after a partial release passes over the half that landed;
#     - present with any other `cksum`: refused, naming the crate and both
#       hashes, since the registry holds bytes this release does not produce;
#     - any other index answer, or an entry that does not parse: refused.
# `publish` runs `cargo publish --no-verify --locked` for each crate <plan>
# names. Nothing builds beside the token: the build job (`publish-check`) ran
# forge, vendored the artifacts and ran the verify dry-run. `cargo publish`
# waits for each crate to appear in the index, so the next one resolves its
# intra-workspace dependencies.
#
# The crates are packaged in one call: cargo then resolves their
# intra-workspace versions among themselves before any is published, and a
# lone libid-contracts would fail to resolve an unpublished libid-identity.
# --allow-dirty admits the vendored artifacts, which are gitignored; the bytes
# equal a separate package of each crate.
#
# Paths are relative to the repository root, and cargo runs in rust/.
# CRATES_INDEX_URL overrides the sparse index, CARGO_BIN the cargo binary,
# and CARGO_TARGET_DIR is honoured as cargo does.
set -euo pipefail

usage="usage: publish-crates.sh check <version> <plan> <built> | publish <version> <plan>"
mode="${1:?$usage}"
version="${2:?$usage}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
plan="$(cd "$(dirname "${3:?$usage}")" && pwd)/$(basename "$3")"
cargo="${CARGO_BIN:-cargo}"
index="${CRATES_INDEX_URL:-https://index.crates.io}"

# Dependency order: libid-contracts depends on the other two.
CRATES=(libid-identity libid-profiles libid-contracts)

# Sparse-index path for a crate name (all our names are >= 4 chars).
index_path() {
  local name="$1"
  printf '%s/%s/%s' "${name:0:2}" "${name:2:2}" "$name"
}

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

# Prints the index `cksum` of <crate> <version>, or nothing when the registry
# has no such version. Fails on any answer other than 200 or 404, and on an
# entry that does not parse.
published_cksum() {
  local crate="$1" body code
  body="$(mktemp)"
  # curl retries a timeout, a 429 and a 5xx, never a 404.
  if ! code="$(curl -sS --max-time 30 --retry 3 -o "$body" -w '%{http_code}' "$index/$(index_path "$crate")")"; then
    rm -f "$body"
    echo "::error::reading the index entry of $crate failed" >&2
    return 1
  fi
  case "$code" in
    200)
      if ! jq -r --arg v "$version" 'select(.vers == $v).cksum' "$body"; then
        rm -f "$body"
        echo "::error::the index entry of $crate does not parse" >&2
        return 1
      fi
      ;;
    404) ;;
    *)
      rm -f "$body"
      echo "::error::the index answered $code for $crate" >&2
      return 1
      ;;
  esac
  rm -f "$body"
}

check() {
  local built packages=() crate local_sum built_sum remote_sum
  built="$(cd "${1:?$usage}" && pwd)"
  for crate in "${CRATES[@]}"; do packages+=(-p "$crate"); done
  (cd "$root/rust" && "$cargo" package --no-verify --locked --allow-dirty "${packages[@]}")
  : >"$plan"
  for crate in "${CRATES[@]}"; do
    local_sum="$(cd "$root/rust" && sha256 "${CARGO_TARGET_DIR:-target}/package/$crate-$version.crate")"
    built_sum="$(sha256 "$built/$crate-$version.crate")"
    if [[ "$built_sum" != "$local_sum" ]]; then
      echo "::error::the build job packaged $crate $version as $built_sum, but this job packages $local_sum." >&2
      return 1
    fi
    remote_sum="$(published_cksum "$crate")"
    if [[ -z "$remote_sum" ]]; then
      echo "$crate $version is not on crates.io; it publishes."
      echo "$crate" >>"$plan"
    elif [[ "$remote_sum" == "$local_sum" ]]; then
      echo "::notice::$crate $version is on crates.io with this release's bytes; skipping it."
    else
      echo "::error::$crate $version is on crates.io as $remote_sum, but this release packages $local_sum." >&2
      return 1
    fi
  done
}

publish() {
  : "${CARGO_REGISTRY_TOKEN:?CARGO_REGISTRY_TOKEN must be set}"
  local crate
  while read -r crate; do
    echo "Publishing $crate $version"
    (cd "$root/rust" && "$cargo" publish --no-verify --locked --allow-dirty -p "$crate")
  done <"$plan"
  echo "OK: all three crates are on crates.io at $version."
}

case "$mode" in
  check) check "${4:-}" ;;
  publish) publish ;;
  *) echo "$usage" >&2; exit 2 ;;
esac
