#!/usr/bin/env bash
# Vendor the ceremony circuits' UltraHonk verifiers from the pinned
# libid-circuits release into solidity/contracts/circuits/<Contract>.sol:
#
#   bearer-link    ->  BearerLinkHonkVerifier.sol    (the x and github profiles)
#   oidc-google    ->  OidcGoogleHonkVerifier.sol    (the google profile)
#   oidc-telegram  ->  OidcTelegramHonkVerifier.sol  (the telegram profile)
#
# and, beside them, the platform table the circuits were built from:
# platforms.json (each platform's node tags, buffers and id shape) and
# handles.json (the shared vector table), the sources of CeremonyProfile's
# tags and of the Rust and TypeScript handle tables.
#
# The pin is solidity/contracts/circuits/circuits.json: the release version
# and each tarball's sha256. Downloads and the release manifest must match it,
# and every circuit must ship the same table. The release's tag must name the
# manifest's commit, and that commit must be on libid-circuits' main. The vendored files are
# gitignored; run this before every build. It also writes two committed
# files: CircuitCodehashes.sol, the runtime code hashes the Platform Verifiers
# pin, and IHonkVerifierErrors.sol, the verifiers' errors named from their
# `*_SELECTOR` constants.
#
# Moving the pin: write the new version and digests (from the release page)
# into circuits.json, run this script, commit circuits.json,
# CircuitCodehashes.sol and IHonkVerifierErrors.sol.
#
# Usage:
#   scripts/vendor-circuit-verifiers.sh                    # write the verifiers from the pin
#   scripts/vendor-circuit-verifiers.sh --local <artifacts>
#
# --local takes the files from a libid-circuits `scripts/build.sh --out
# <artifacts>` build, for development only; the written verifiers say so.
#
# Requires curl, git, jq, tar, forge, cast and shasum or sha256sum.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SOLIDITY="$REPO_ROOT/solidity"
DEST_REL="contracts/circuits"
DEST="$SOLIDITY/$DEST_REL"
PIN="$DEST/circuits.json"
CODEHASHES="CircuitCodehashes.sol"
HONK_ERRORS="IHonkVerifierErrors.sol"
CIRCUITS_REPO="https://github.com/libid-org/libID-circuits"
RELEASES="$CIRCUITS_REPO/releases/download"

LOCAL=""
if [[ "${1:-}" == "--local" ]]; then
    LOCAL="${2:?--local needs an artifacts directory}"
    shift 2
fi
if [[ $# -gt 0 ]]; then
    echo "unknown argument: $1" >&2
    exit 2
fi

for tool in curl git jq tar forge cast cmp; do
    command -v "$tool" >/dev/null || { echo "$tool is required" >&2; exit 1; }
done
sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d' ' -f1
    else
        shasum -a 256 "$1" | cut -d' ' -f1
    fi
}

[[ -f "$PIN" ]] || { echo "no pin at $PIN" >&2; exit 1; }

# The pin's circuits, read once: each one's name, contract and tarball sha256
# ("null" until a release is pinned).
CIRCUITS=() CONTRACTS=() DIGESTS=()
while IFS=$'\t' read -r circuit contract digest; do
    CIRCUITS+=("$circuit") CONTRACTS+=("$contract") DIGESTS+=("$digest")
done < <(jq -r '.circuits | to_entries[] | "\(.key)\t\(.value.contract)\t\(.value.sha256)"' "$PIN")

# The platform table every circuit ships, staged from the first circuit. The
# rest must match it byte for byte, since the generators read one table.
TABLES=(platforms.json handles.json)
stage_tables() {
    local dir="$1" circuit="$2" name
    for name in "${TABLES[@]}"; do
        [[ -f "$dir/$name" ]] ||
            { echo "$circuit: no $name; the build predates the shipped platform table, or is not libid-circuits'" >&2; exit 1; }
        if [[ -f "$STAGE/$name" ]]; then
            cmp -s "$dir/$name" "$STAGE/$name" ||
                { echo "$circuit: its $name differs from another circuit's; the circuits were built from different tables" >&2; exit 1; }
        else
            cp "$dir/$name" "$STAGE/$name"
        fi
    done
}

# Check a verifier's shape and stage it formatted. Shared by both modes.
write_verifier() {
    local src="$1" contract="$2" banner="$3" contracts
    [[ -f "$src" ]] || { echo "no $contract.sol at $src" >&2; exit 1; }
    contracts="$(grep -c '^contract ' "$src" || true)"
    [[ "$contracts" == 1 ]] ||
        { echo "$contract.sol: expected one contract, found $contracts" >&2; exit 1; }
    grep -q "^contract $contract is IVerifier" "$src" ||
        { echo "$contract.sol: its contract is not '$contract is IVerifier'" >&2; exit 1; }
    if grep -q '^library ' "$src"; then
        echo "$contract.sol: declares a library; the crate deploys verifiers unlinked" >&2
        exit 1
    fi
    # Twice: one forge fmt pass leaves bb's Yul `for` blocks unsettled.
    awk -v banner="$banner" '
        !done && /^pragma / { print banner; done = 1 }
        { print }
    ' "$src" | (cd "$SOLIDITY" && forge fmt --raw - | forge fmt --raw -) > "$STAGE/$contract.sol"
}

# Write the runtime code hash (EXTCODEHASH) of each verifier just written.
# Only the verifiers are compiled, so a stale constants file cannot block it.
write_codehashes() {
    local origin="$1" out="$DEST/$CODEHASHES" i name hash
    local -a sources=()
    for i in "${!CIRCUITS[@]}"; do
        sources+=("$DEST_REL/${CONTRACTS[$i]}.sol")
    done
    (cd "$SOLIDITY" && forge build "${sources[@]}" >/dev/null)
    {
        echo "// SPDX-License-Identifier: MIT"
        echo "pragma solidity ^0.8.24;"
        echo
        echo "// Generated by scripts/vendor-circuit-verifiers.sh from $origin. Do not edit."
        echo
        echo "/// @notice The runtime code hash of each circuit's vendored Honk verifier: what"
        echo "///         EXTCODEHASH reports at any deployed copy. A Platform Verifier pins"
        echo "///         its own circuit's and refuses every other verifier."
        echo "library CircuitCodehashes {"
        for i in "${!CIRCUITS[@]}"; do
            name="$(tr 'a-z-' 'A-Z_' <<< "${CIRCUITS[$i]}")"
            hash="$(jq -r '.deployedBytecode.object' "$SOLIDITY/out/${CONTRACTS[$i]}.sol/${CONTRACTS[$i]}.json" | cast keccak)"
            echo "    /// \`${CONTRACTS[$i]}\`, the \`${CIRCUITS[$i]}\` circuit's verifier."
            echo "    bytes32 internal constant $name = $hash;"
        done
        echo "}"
    } | (cd "$SOLIDITY" && forge fmt --raw -) > "$out"
    echo "==> runtime code hashes -> $DEST_REL/$CODEHASHES"
}

# The error a verifier's `<NAME>_SELECTOR = 0x<selector>` constant raises, as
# a Solidity declaration. bb names each constant after its error: the error
# is the name in PascalCase, or as written, with zero to four uint256
# parameters, and `cast sig` must give back the selector.
honk_error() {
    local constant="$1" selector="$2" base pascal name args k signature
    base="${constant%_SELECTOR}"
    pascal="$(awk -F_ '{ for (i = 1; i <= NF; i++) printf "%s%s", substr($i, 1, 1), tolower(substr($i, 2)) }' <<< "$base")"
    for name in "$pascal" "$base"; do
        args=""
        for k in 0 1 2 3 4; do
            signature="$name($args)"
            if [[ "$(cast sig "$signature")" == "$selector" ]]; then
                echo "error ${signature//,/, };"
                return
            fi
            args="${args:+$args,}uint256"
        done
    done
    echo "$constant = $selector names no error this script can derive" >&2
    exit 1
}

# Write the errors the verifiers just written raise, as an interface a client
# decodes reverts against: bb reverts from assembly and declares none.
write_honk_errors() {
    local origin="$1" out="$DEST/$HONK_ERRORS" i constant selector
    local -a seen=()
    {
        echo "// SPDX-License-Identifier: MIT"
        echo "pragma solidity ^0.8.24;"
        echo
        echo "// Generated by scripts/vendor-circuit-verifiers.sh from $origin. Do not edit."
        echo
        echo "/// @title IHonkVerifierErrors"
        echo "/// @notice What a vendored Honk verifier reverts with, as an ABI a client can"
        echo "///         decode against: one error per \`*_SELECTOR\` constant of the verifiers."
        echo "interface IHonkVerifierErrors {"
        for i in "${!CIRCUITS[@]}"; do
            while read -r constant selector; do
                [[ " ${seen[*]-} " == *" $selector "* ]] && continue
                seen+=("$selector")
                echo "    /// \`$constant\`."
                echo "    $(honk_error "$constant" "$selector")"
            done < <(grep -oE '[A-Z0-9_]+_SELECTOR = 0x[0-9a-f]{8}' "$DEST/${CONTRACTS[$i]}.sol" | tr -d '=' | tr -s ' ')
        done
        echo "}"
    } | (cd "$SOLIDITY" && forge fmt --raw -) > "$out"
    echo "==> verifier errors -> $DEST_REL/$HONK_ERRORS"
}

if [[ -n "$LOCAL" ]]; then
    LOCAL="$(cd "$LOCAL" && pwd)"
    STAGE="$(mktemp -d)"
    trap 'rm -rf "$STAGE"' EXIT
    # Name the libid-circuits commit if the build recorded one, never the local
    # path. `unknown` means a build outside a git work tree.
    origin="a local libid-circuits build"
    if [[ -f "$LOCAL/commit" ]]; then
        commit="$(< "$LOCAL/commit")"
        if [[ "$commit" == unknown ]]; then
            origin="a local libid-circuits build of an unknown commit"
        elif [[ "$commit" =~ ^[0-9a-f]{40}(-dirty)?$ ]]; then
            origin="a local libid-circuits build of commit $commit"
        else
            echo "$LOCAL/commit is not <40-hex>[-dirty] or unknown; rebuild with libid-circuits' build.sh" >&2
            exit 1
        fi
    fi
    for i in "${!CIRCUITS[@]}"; do
        circuit="${CIRCUITS[$i]}" contract="${CONTRACTS[$i]}"
        stage_tables "$LOCAL/$circuit" "$circuit"
        write_verifier "$LOCAL/$circuit/$contract.sol" "$contract" \
            "// UNRELEASED: $circuit, from $origin, by scripts/vendor-circuit-verifiers.sh --local.\n// Not pinned by circuits.json. Develop against it; never deploy it."
        echo "==> $circuit -> $DEST_REL/$contract.sol (local, unpinned)"
    done
    cp "$STAGE"/*.sol "$STAGE"/*.json "$DEST/"
    echo "==> ${TABLES[*]} -> $DEST_REL/ (local, unpinned)"
    write_codehashes "$origin (unreleased, unpinned)"
    write_honk_errors "$origin (unreleased, unpinned)"
    exit 0
fi

unreleased=""
for i in "${!CIRCUITS[@]}"; do
    [[ "${DIGESTS[$i]}" != null ]] || unreleased+="${unreleased:+ }${CIRCUITS[$i]}"
done
[[ -z "$unreleased" ]] || {
    echo "circuits.json pins no release for: $unreleased" >&2
    echo "  build libid-circuits and run: scripts/vendor-circuit-verifiers.sh --local <artifacts>" >&2
    exit 1
}
VERSION="$(jq -r '.version' "$PIN")"
[[ -n "$VERSION" && "$VERSION" != "null" ]] || { echo "no version in $PIN" >&2; exit 1; }
TAG="v$VERSION"
echo "==> libid-circuits $TAG"

WORK="$(mktemp -d)"
STAGE="$(mktemp -d)"
trap 'rm -rf "$WORK" "$STAGE"' EXIT

# The release's own manifest: held to the pin, then used for the per-file
# check inside each tarball.
curl -fsSL -o "$WORK/manifest.json" "$RELEASES/$TAG/manifest.json"
released="$(jq -r '.version' "$WORK/manifest.json")"
[[ "$released" == "$VERSION" ]] ||
    { echo "the $TAG manifest declares version '$released', the pin says $VERSION" >&2; exit 1; }

# The commit the release was built from: the one its tag names, on main.
# `tree:0` fetches the commits alone.
commit="$(jq -r '.commit' "$WORK/manifest.json")"
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] ||
    { echo "the $TAG manifest names no commit: '$commit'" >&2; exit 1; }
history="$WORK/circuits.git"
git init -q --bare "$history"
git -C "$history" fetch -q --no-tags --filter=tree:0 "$CIRCUITS_REPO" \
    "refs/heads/main:refs/heads/main" "refs/tags/$TAG:refs/tags/$TAG" ||
    { echo "cannot fetch main and $TAG of $CIRCUITS_REPO" >&2; exit 1; }
tagged="$(git -C "$history" rev-parse --verify "refs/tags/$TAG^{commit}")"
[[ "$tagged" == "$commit" ]] ||
    { echo "the $TAG manifest names commit $commit, the tag names $tagged" >&2; exit 1; }
git -C "$history" merge-base --is-ancestor "$commit" refs/heads/main ||
    { echo "$TAG is commit $commit, which is not on libid-circuits' main" >&2; exit 1; }

for i in "${!CIRCUITS[@]}"; do
    circuit="${CIRCUITS[$i]}" contract="${CONTRACTS[$i]}" want="${DIGESTS[$i]}"
    tarball="libid-circuits-$VERSION-$circuit.tar.gz"
    curl -fsSL -o "$WORK/$tarball" "$RELEASES/$TAG/$tarball"

    # Integrity rests on the committed digest, never on a downloaded one.
    got="$(sha256 "$WORK/$tarball")"
    [[ "$got" == "$want" ]] ||
        { echo "$tarball: sha256 $got, the pin says $want" >&2; exit 1; }
    declared="$(jq -r --arg t "$tarball" '.tarballs[$t].sha256' "$WORK/manifest.json")"
    [[ "$declared" == "$want" ]] ||
        { echo "$tarball: the $TAG manifest declares sha256 '$declared', the pin says $want" >&2; exit 1; }

    mkdir -p "$WORK/$circuit"
    tar xzf "$WORK/$tarball" -C "$WORK/$circuit"
    # Every file the manifest lists must be in the tarball at its digest. This
    # catches a misassembled release.
    while IFS=$'\t' read -r name file_want; do
        [[ -f "$WORK/$circuit/$name" ]] ||
            { echo "$tarball: the manifest lists $name, the tarball lacks it" >&2; exit 1; }
        file_got="$(sha256 "$WORK/$circuit/$name")"
        [[ "$file_got" == "$file_want" ]] ||
            { echo "$tarball: $name sha256 $file_got, the manifest says $file_want" >&2; exit 1; }
    done < <(jq -r --arg t "$tarball" '.tarballs[$t].files | to_entries[] | "\(.key)\t\(.value)"' "$WORK/manifest.json")

    stage_tables "$WORK/$circuit" "$circuit"
    write_verifier "$WORK/$circuit/$contract.sol" "$contract" \
        "// Vendored from libid-circuits $TAG ($tarball) by scripts/vendor-circuit-verifiers.sh. Do not edit.\n// The pin is $DEST_REL/circuits.json; \`forge fmt\` is the only change to what shipped."
    echo "==> $circuit -> $DEST_REL/$contract.sol"
done

cp "$STAGE"/*.sol "$STAGE"/*.json "$DEST/"
echo "==> ${TABLES[*]} -> $DEST_REL/"
write_codehashes "libid-circuits $TAG"
write_honk_errors "libid-circuits $TAG"
