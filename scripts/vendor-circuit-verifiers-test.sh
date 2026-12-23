#!/usr/bin/env bash
# Tests which release vendor-circuit-verifiers.sh takes, against a local
# libid-circuits and a stub curl.
#
#   vendor-circuit-verifiers-test.sh
#
# The stub serves one manifest and refuses every tarball, so a case has passed
# the release checks once a tarball is asked for. Cases:
#   - on main: a tag, plain or annotated, on a commit of main passes, also
#     when main has moved past it;
#   - other commit: a manifest naming a commit other than the tag's is refused;
#   - no commit: a manifest whose commit is not 40 hex digits is refused;
#   - beside main: a tag on a commit main does not hold is refused;
#   - no answer: a missing tag and a repository that does not answer are
#     refused.
# Needs bash, git and jq.
set -euo pipefail

script="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/vendor-circuit-verifiers.sh"
version="$(jq -r .version "$(dirname "$script")/../solidity/contracts/circuits/circuits.json")"
tag="v$version"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

mkdir -p "$work/bin"
cat >"$work/bin/curl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
while [[ $# -gt 1 ]]; do
  [[ "$1" == -o ]] && out="$2"
  shift
done
[[ "$1" == */manifest.json ]] || { echo "stub curl: asked for ${1##*/}" >&2; exit 22; }
cp "$STUB_MANIFEST" "$out"
EOF
# Found on PATH by the script, never run before a tarball is unpacked.
for tool in forge cast; do printf '#!/usr/bin/env bash\nexit 2\n' >"$work/bin/$tool"; done
chmod +x "$work/bin/"*
export PATH="$work/bin:$PATH" STUB_MANIFEST="$work/manifest.json"

# The script's libid-circuits address leads to the local repository.
circuits="$work/libID-circuits"
export GIT_CONFIG_GLOBAL="$work/gitconfig" GIT_CONFIG_NOSYSTEM=1
git config --global user.name test
git config --global user.email test@example.com
git config --global uploadpack.allowFilter true
git config --global "url.file://$circuits.insteadOf" https://github.com/libid-org/libID-circuits

git init -q -b main "$circuits"
commit() { git -C "$circuits" commit -q --allow-empty -m "$1" && git -C "$circuits" rev-parse HEAD; }
first="$(commit first)"
released="$(commit released)"
commit later >/dev/null
git -C "$circuits" switch -q -c beside "$first"
beside="$(commit beside)"

# case_is <name> <commit in the manifest> <words of the answer>
case_is() {
  local name="$1" output
  jq -n --arg version "$version" --arg commit "$2" \
    '{version: $version, commit: $commit}' >"$STUB_MANIFEST"
  if output="$("$script" 2>&1)"; then fail "$name: the script succeeded"; fi
  [[ "$output" == *"$3"* ]] || fail "$name: expected '$3', got: $output"
  if [[ "$3" != "stub curl"* && "$output" == *"stub curl"* ]]; then
    fail "$name: a tarball was asked for: $output"
  fi
  echo "ok: $name"
}

passes="stub curl: asked for libid-circuits-$version-"

case_is "no tag" "$released" "cannot fetch main and $tag"
git -C "$circuits" tag "$tag" "$released"
case_is "on main" "$released" "$passes"
case_is "other commit" "$first" "the tag names $released"
case_is "no commit" main "names no commit: 'main'"
git -C "$circuits" tag -f -a -m "$tag" "$tag" "$released" >/dev/null
case_is "on main, annotated tag" "$released" "$passes"
git -C "$circuits" tag -f "$tag" "$beside" >/dev/null
case_is "beside main" "$beside" "not on libid-circuits' main"
mv "$circuits" "$circuits.gone"
case_is "no answer" "$released" "cannot fetch main and $tag"
