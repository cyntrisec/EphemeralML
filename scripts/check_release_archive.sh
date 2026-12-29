#!/usr/bin/env bash
# Check a release archive the way a user meets it: unpacked into an empty
# directory, with no clone of the repository around it.
#
# Usage: scripts/check_release_archive.sh <archive.tar.gz>
#
# The programs must start, and the packaged scripts must parse.
#
# The gcp commands run the project's scripts, and some of those build the
# container image and the tools from the sources, so they need a clone of the
# repository. Run from the unpacked archive, a gcp command must either work or
# stop and say that it needs a clone. Any other failure, such as the bare
# "Could not find EphemeralML project root" of 0.3.0, fails the check.
set -euo pipefail

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

archive="${1:-}"
[ -n "$archive" ] || fail "usage: check_release_archive.sh <archive.tar.gz>"
[ -f "$archive" ] || fail "no such archive: $archive"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
tar xzf "$archive" -C "$work"

# An archive unpacks into one directory.
entries=("$work"/*)
[ "${#entries[@]}" -eq 1 ] && [ -d "${entries[0]}" ] ||
    fail "expected one directory in the archive, found: ${entries[*]##*/}"
root="${entries[0]}"

# If a directory above the temporary one looked like the project, the gcp
# commands would find it there, and this check would test something else.
dir="$root"
while [ "$dir" != "/" ]; do
    dir="$(dirname "$dir")"
    if [ -e "$dir/Cargo.toml" ] && [ -e "$dir/scripts" ]; then
        fail "$dir looks like a project directory; set TMPDIR to a place outside it"
    fi
done

cd "$root"

for program in ephemeralml ephemeralml-verify ephemeralml-compliance; do
    [ -x "bin/$program" ] || fail "bin/$program is missing or not executable"
    "bin/$program" --help >/dev/null || fail "bin/$program --help failed"
done
version="$(bin/ephemeralml --version)" || fail "bin/ephemeralml --version failed"
echo "ok: $version starts, and so do ephemeralml-verify and ephemeralml-compliance"

for script in scripts/gcp/*.sh scripts/lib/*.sh; do
    [ -f "$script" ] || fail "no scripts in the archive under ${script%/*}"
    bash -n "$script" || fail "$script does not parse"
done
echo "ok: the packaged scripts parse"

gcp_command() {
    local output status=0
    output="$(bin/ephemeralml gcp "$@" 2>&1)" || status=$?
    if [ "$status" -eq 0 ]; then
        echo "ok: 'ephemeralml gcp $1' works from the archive"
    elif grep -q "clone of the repository" <<<"$output"; then
        echo "ok: 'ephemeralml gcp $1' says that it needs a clone of the repository"
    else
        echo "$output" >&2
        fail "'ephemeralml gcp $1' failed (exit $status) without saying what it needs"
    fi
}

gcp_command verify --project example-project --dry-run
gcp_command setup-kms --project example-project --dry-run \
    --image-digest "sha256:abababababababababababababababababababababababababababababababab"

echo "release archive ok: ${archive##*/}"
