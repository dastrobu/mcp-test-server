#!/bin/sh
# Builds mcp-test-server and stores the binary under
# snapshots/<platform>/mcp-test-server-<name>, so builds of different SDK
# versions can be kept side by side (e.g. to test MCP clients against old and
# new servers).
#
# Every binary gets a provenance file next to it (<binary>.info) recording the
# git ref, commit, branch, whether the tree was dirty, the resolved rmcp
# version, and the binary's SHA-256.
#
# Usage:
#   scripts/snapshot.sh [<ref> [<name>]]   build a snapshot
#   scripts/snapshot.sh --list             list snapshots and verify checksums
#
#   ref   git ref to build. Without it, the working tree is built as is,
#         including uncommitted changes.
#   name  snapshot name (default: rmcp-<version> as resolved in the build's
#         Cargo.lock, falling back to the short commit hash)
#
# Examples:
#   scripts/snapshot.sh                                # snapshot the working tree
#   scripts/snapshot.sh origin/legacy/rmcp-1 legacy    # snapshot the legacy SDK as "legacy"
#
# Cargo.lock is not committed, so building a ref copies the working tree's
# Cargo.lock into it. If the ref's Cargo.toml requires an incompatible rmcp
# version, cargo resolves the newest compatible one instead; the recorded rmcp
# version always reflects what was actually built.
set -eu

repo_root="$(git rev-parse --show-toplevel)"
cd "$repo_root"
platform="$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)"
snapshot_dir="$repo_root/snapshots/$platform"

sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d ' ' -f 1
    else
        shasum -a 256 "$1" | cut -d ' ' -f 1
    fi
}

if [ "${1:-}" = "--list" ]; then
    found=false
    for info in "$snapshot_dir"/*.info; do
        [ -f "$info" ] || continue
        found=true
        binary="${info%.info}"
        expected="$(sed -n 's/^sha256=//p' "$info")"
        if [ ! -f "$binary" ]; then
            status="MISSING BINARY"
        elif [ "$(sha256 "$binary")" = "$expected" ]; then
            status="ok"
        else
            status="CHECKSUM MISMATCH (binary changed after the snapshot was taken)"
        fi
        echo "$(basename "$binary"): $status"
        sed 's/^/    /' "$info"
    done
    if [ "$found" = false ]; then
        echo "no snapshots in $snapshot_dir"
    fi
    exit 0
fi

# Separate per platform: the repo may be shared between a host and a VM, and
# builds for different platforms must not overwrite each other. One target
# dir per platform is shared by all snapshot builds, so dependencies are not
# rebuilt from scratch for every ref.
target_dir="$repo_root/target/snapshots/$platform"

if [ "$#" -ge 1 ]; then
    ref="$1"
    commit="$(git rev-parse "$ref^{commit}")"
    branch="$ref"
    dirty=false
    source_dir="$(mktemp -d "${TMPDIR:-/tmp}/mcp-test-server-snapshot.XXXXXX")"
    cleanup() {
        git worktree remove --force "$source_dir" >/dev/null 2>&1 || rm -rf "$source_dir"
    }
    trap cleanup EXIT INT TERM
    git worktree add --detach "$source_dir" "$commit" >/dev/null
    if [ -f "$repo_root/Cargo.lock" ]; then
        cp "$repo_root/Cargo.lock" "$source_dir/Cargo.lock"
    fi
else
    ref="(working tree)"
    commit="$(git rev-parse HEAD)"
    branch="$(git rev-parse --abbrev-ref HEAD)"
    dirty=false
    if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
        dirty=true
    fi
    source_dir="$repo_root"
fi

CARGO_TARGET_DIR="$target_dir" cargo build --release --manifest-path "$source_dir/Cargo.toml"

rmcp_version="$(sed -n '/^name = "rmcp"$/{n;s/^version = "\(.*\)"$/\1/p;}' "$source_dir/Cargo.lock" | head -n 1)"
if [ "$#" -ge 2 ]; then
    name="$2"
elif [ -n "$rmcp_version" ]; then
    name="rmcp-$rmcp_version"
else
    name="$(git rev-parse --short "$commit")"
fi

destination="$snapshot_dir/mcp-test-server-$name"
mkdir -p "$snapshot_dir"
# Replace via rename so a snapshot that is currently running can be updated.
cp "$target_dir/release/mcp-test-server" "$destination.tmp"
mv -f "$destination.tmp" "$destination"

cat >"$destination.info" <<EOF
ref=$ref
branch=$branch
commit=$commit
dirty=$dirty
rmcp=$rmcp_version
platform=$platform
built=$(date -u +%Y-%m-%dT%H:%M:%SZ)
sha256=$(sha256 "$destination")
EOF

echo "$destination"
sed 's/^/    /' "$destination.info"
