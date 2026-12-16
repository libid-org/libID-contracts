#!/usr/bin/env bash
# Tests publish-crates.sh against a local sparse index and a stub cargo.
#
#   publish-crates-test.sh
#
# The index is a folder served over HTTP on 127.0.0.1, so a crate with no
# entry answers 404 as crates.io does. The stub cargo writes a fixed .crate per
# crate for `package` and logs every `publish`; the build job's .crates are the
# same bytes unless a case changes one. Cases:
#   - absent: a crate that 404s and ones listing only other versions publish,
#     with --no-verify --locked, in dependency order;
#   - equal: a version whose `cksum` is the .crate's sha256 is skipped;
#   - different: any other `cksum` is refused, naming the crate and both hashes;
#   - rebuilt: a .crate other than the build job's is refused;
#   - index error: an entry that does not parse, and an index that does not
#     answer, are refused.
# Needs bash, curl, jq and python3.
set -euo pipefail

script="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/publish-crates.sh"
work="$(mktemp -d)"
server=""
cleanup() {
  if [[ -n "$server" ]]; then kill "$server"; fi
  rm -rf "$work"
}
trap cleanup EXIT

version=0.26.0
crates=(libid-identity libid-profiles libid-contracts)
fail() { echo "FAIL: $*" >&2; exit 1; }

# The stub: `package` writes "<crate> bytes" as each named crate's .crate;
# `publish` appends its arguments to publish.log.
mkdir -p "$work/bin"
cat >"$work/bin/cargo" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
case "$1" in
  package)
    mkdir -p "$CARGO_TARGET_DIR/package"
    while [[ $# -gt 0 ]]; do
      if [[ "$1" == -p ]]; then
        printf '%s bytes\n' "$2" >"$CARGO_TARGET_DIR/package/$2-$STUB_VERSION.crate"
        shift
      fi
      shift
    done
    ;;
  publish) echo "$*" >>"$STUB_LOG" ;;
  *) echo "stub cargo: unexpected $1" >&2; exit 2 ;;
esac
EOF
chmod +x "$work/bin/cargo"

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum | cut -d' ' -f1
  else
    shasum -a 256 | cut -d' ' -f1
  fi
}
local_sum() { printf '%s bytes\n' "$1" | sha256; }

# The build job's .crates: the bytes the stub packages.
built() {
  rm -rf "$work/built"
  mkdir -p "$work/built"
  for crate in "${crates[@]}"; do printf '%s bytes\n' "$crate" >"$work/built/$crate-$version.crate"; done
}

# Writes one index line for <crate> <vers> <cksum>.
entry() {
  local dir="$work/index/${1:0:2}/${1:2:2}"
  mkdir -p "$dir"
  jq -cn --arg name "$1" --arg vers "$2" --arg cksum "$3" \
    '{name: $name, vers: $vers, cksum: $cksum, deps: [], features: {}, yanked: false}' >>"$dir/$1"
}

# The server prints its port on its first line; reading that line waits for it.
mkdir -p "$work/index"
exec 3< <(exec python3 -u -c '
import http.server, functools, sys
handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=sys.argv[1])
handler.func.log_message = lambda *args: None
server = http.server.HTTPServer(("127.0.0.1", 0), handler)
print(server.server_address[1])
server.serve_forever()
' "$work/index")
server=$!
read -r port <&3

run() {
  rm -rf "$work/target" "$work/publish.log" "$work/plan"
  touch "$work/publish.log"
  CARGO_BIN="$work/bin/cargo" CARGO_TARGET_DIR="$work/target" STUB_VERSION="$version" \
    STUB_LOG="$work/publish.log" CRATES_INDEX_URL="$1" CARGO_REGISTRY_TOKEN=test \
    bash -c '"$0" check "$1" "$2" "$3" && "$0" publish "$1" "$2"' "$script" "$version" "$work/plan" "$work/built"
}

# Absent: identity has no entry (404); profiles and contracts list only 0.25.0.
built
for crate in libid-profiles libid-contracts; do entry "$crate" 0.25.0 "$(local_sum old)"; done
run "http://127.0.0.1:$port" >/dev/null || fail "absent: the run failed"
expected="publish --no-verify --locked --allow-dirty -p libid-identity
publish --no-verify --locked --allow-dirty -p libid-profiles
publish --no-verify --locked --allow-dirty -p libid-contracts"
[[ "$(cat "$work/publish.log")" == "$expected" ]] || fail "absent: published $(cat "$work/publish.log")"
echo "ok: absent versions publish with --no-verify --locked in dependency order"

# Equal: identity and profiles are on the index with these bytes.
entry libid-identity "$version" "$(local_sum libid-identity)"
entry libid-profiles "$version" "$(local_sum libid-profiles)"
run "http://127.0.0.1:$port" >/dev/null || fail "equal: the run failed"
expected="publish --no-verify --locked --allow-dirty -p libid-contracts"
[[ "$(cat "$work/publish.log")" == "$expected" ]] || fail "equal: published $(cat "$work/publish.log")"
echo "ok: a version on the index with the same bytes is skipped"

# Rebuilt: the build job packaged contracts as other bytes.
printf 'other bytes\n' >"$work/built/libid-contracts-$version.crate"
if run "http://127.0.0.1:$port" >"$work/out" 2>&1; then fail "rebuilt: the run passed"; fi
grep -qF "the build job packaged libid-contracts $version as $(local_sum other), but this job packages $(local_sum libid-contracts)" "$work/out" \
  || fail "rebuilt: no refusal naming the crate and both hashes: $(cat "$work/out")"
[[ ! -s "$work/publish.log" ]] || fail "rebuilt: published $(cat "$work/publish.log")"
echo "ok: a .crate other than the build job's is refused before any publish"
built

# Different: contracts is on the index with other bytes.
other="$(local_sum other)"
entry libid-contracts "$version" "$other"
if run "http://127.0.0.1:$port" >"$work/out" 2>&1; then fail "different: the run passed"; fi
grep -qF "libid-contracts $version is on crates.io as $other, but this release packages $(local_sum libid-contracts)" "$work/out" \
  || fail "different: no refusal naming the crate and both hashes: $(cat "$work/out")"
[[ ! -s "$work/publish.log" ]] || fail "different: published $(cat "$work/publish.log")"
echo "ok: a version on the index with other bytes is refused before any publish"

# Index error: profiles' entry is not JSON.
echo "<html>not an index</html>" >"$work/index/li/bi/libid-profiles"
if run "http://127.0.0.1:$port" >"$work/out" 2>&1; then fail "unparseable entry: the run passed"; fi
grep -qF "the index entry of libid-profiles does not parse" "$work/out" || fail "unparseable entry: $(cat "$work/out")"
[[ ! -s "$work/publish.log" ]] || fail "unparseable entry: published $(cat "$work/publish.log")"
echo "ok: an index entry that does not parse is refused before any publish"

# Index error: nothing listens on the port the server held once it stops.
kill "$server"
wait "$server" 2>/dev/null || true
server=""
if run "http://127.0.0.1:$port" >"$work/out" 2>&1; then fail "index error: the run passed"; fi
grep -qF "reading the index entry of libid-identity failed" "$work/out" || fail "index error: $(cat "$work/out")"
[[ ! -s "$work/publish.log" ]] || fail "index error: published $(cat "$work/publish.log")"
echo "ok: an index that does not answer is refused before any publish"
