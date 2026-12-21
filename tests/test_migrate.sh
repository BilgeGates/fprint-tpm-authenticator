#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs fpta-migrate as root of a user namespace in which alice and fpta exist.
set -euo pipefail

migrate=$(realpath "$1")
if [[ ${FPTA_MIGRATE_NS:-} != 1 ]]; then
    if ! unshare --map-root-user --map-auto --mount --fork true >/dev/null 2>&1; then
        echo "no user namespace with subordinate ids (newuidmap): skipped"
        exit 77
    fi
    FPTA_MIGRATE_NS=1 exec unshare --map-root-user --map-auto --mount --fork "$0" "$@"
fi

fail() { echo "FAIL: $*" >&2; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
chmod 0755 "$tmp"
home="$tmp/home/alice"
printf 'root:x:0:0::/root:/bin/sh\nalice:x:1001:1001::%s:/bin/sh\n' "$home" >"$tmp/passwd"
printf 'fpta:x:1002:1002::/var/lib/fpta:/usr/bin/nologin\n' >>"$tmp/passwd"
printf 'root:x:0:\nalice:x:1001:\nfpta:x:1002:\n' >"$tmp/group"
mount --bind "$tmp/passwd" /etc/passwd
mount --bind "$tmp/group" /etc/group
mount -t tmpfs tmpfs /var/lib

run() { bash "$migrate" alice 2>&1; }
src="$home/.local/share/fpta"
dest=/var/lib/fpta/1001
key=$(printf 'a%.0s' {1..64})

mkdir -p "$home"
chown -R 1001:1001 "$tmp/home"
out=$(run) && fail "migrated without a source"
[[ $out == *"nothing to migrate"* ]] || fail "missing source: $out"

as_alice() { setpriv --reuid=1001 --regid=1001 --clear-groups -- "$@"; }
as_alice mkdir -p "$src/rk"
echo "root only" >"$tmp/shadow"
chmod 0600 "$tmp/shadow"
as_alice ln -s "$tmp/shadow" "$src/secret"
as_alice sh -c "echo 7 >'$src/counter'"
out=$(run) && fail "followed a secret symlink to a root-only file"
[[ $out == *"cannot read"* ]] || fail "secret symlink: $out"
[[ -z $(ls -A /var/lib/fpta) ]] || fail "a failed run left files behind"

as_alice rm "$src/secret"
as_alice sh -c "head -c 32 /dev/urandom >'$src/secret'"
as_alice sh -c "echo passkey >'$src/rk/$key'"
as_alice sh -c "echo junk >'$src/rk/notes.txt'"
as_alice sh -c "echo hidden >'$src/rk/.$key.tmp'"
as_alice ln -s "$tmp/shadow" "$src/rk/$(printf 'b%.0s' {1..64})"

as_alice flock "$src/lock" sleep 3 &
sleep 0.5
out=$(run) && fail "migrated while the old daemon held the lock"
[[ $out == *"still uses"* ]] || fail "lock: $out"
wait

out=$(run) || fail "migration failed: $out"
[[ $out == *"Moved 1 passkey(s)"* ]] || fail "count: $out"
cmp -s "$src/secret" "$dest/secret" || fail "secret differs"
cmp -s "$src/counter" "$dest/counter" || fail "counter differs"
cmp -s "$src/rk/$key" "$dest/rk/$key" || fail "passkey differs"
[[ $(find "$dest/rk" -mindepth 1 | wc -l) == 1 ]] || fail "copied extra files"
[[ $(stat -c '%u %a' /var/lib/fpta "$dest" "$dest/rk" | sort -u) == "1002 700" ]] ||
    fail "directory owner or mode"
[[ $(stat -c '%u %a' "$dest/secret" "$dest/counter" "$dest/rk/$key" | sort -u) == "1002 600" ]] ||
    fail "file owner or mode"
[[ $(ls -A /var/lib/fpta) == 1001 ]] || fail "temporary directory left behind"

out=$(run) && fail "overwrote migrated passkeys"
[[ $out == *"refusing to overwrite"* ]] || fail "second run: $out"

echo "fpta-migrate: all checks passed"
