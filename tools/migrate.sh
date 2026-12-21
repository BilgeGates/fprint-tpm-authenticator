#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Moves passkeys from ~/.local/share/fpta (releases up to 0.2.0) to fpta-signer.
set -euo pipefail
umask 077
cd /

die() { echo "fpta-migrate: $*" >&2; exit 1; }

(( EUID == 0 )) || die "run as root: sudo fpta-migrate [USER]"
user=${1:-${SUDO_USER:-}}
[[ -n $user && $user != root ]] || die "name the user: sudo fpta-migrate USER"
uid=$(id -u "$user") || die "no such user: $user"
gid=$(id -g "$user")
home=$(getent passwd "$user" | cut -d: -f6)
src="$home/.local/share/fpta"
root=/var/lib/fpta
dest="$root/$uid"

# Every path below $src is the user's: read it with the user's rights only.
as_user() { setpriv --reuid="$uid" --regid="$gid" --init-groups --inh-caps=-all -- "$@"; }

id -u fpta >/dev/null 2>&1 || die "system user fpta is missing; run systemd-sysusers"
as_user test -d "$src" -a ! -L "$src" || die "nothing to migrate: $src does not exist"
as_user test -f "$src/secret" -a -f "$src/counter" -a -d "$src/rk" ||
    die "$src is incomplete"
if [[ -e $dest ]] && [[ -n $(ls -A "$dest") ]]; then
    die "$dest already holds passkeys; refusing to overwrite them"
fi
if ! as_user flock -n "$src/lock" true; then
    die "an old fptad still uses $src; run: systemctl --user stop fptad.service"
fi

names=$(as_user find "$src/rk" -maxdepth 1 -type f -printf '%f\n') || die "cannot list $src/rk"

# Built aside and renamed, so a failed run leaves nothing that blocks the next one.
install -d -o fpta -g fpta -m 0700 "$root"
stage=$(mktemp -d "$root/.migrate.XXXXXX")
trap 'rm -rf -- "$stage"' EXIT
mkdir "$stage/rk"
copy() { as_user cat -- "$src/$1" >"$stage/$1" || die "cannot read $src/$1"; }
copy secret
copy counter
count=0
while IFS= read -r name; do
    [[ $name =~ ^[0-9a-f]{64}$ ]] || continue
    copy "rk/$name"
    count=$((count + 1))
done <<<"$names"
chown -R fpta:fpta "$stage"
mv -T -- "$stage" "$dest"

cat <<MSG
Moved $count passkey(s) of $user to $dest.
The old copy is still in $src. After you have signed in with a passkey once:
    rm -r $src
    sudo gpasswd -d $user tss
then log out and back in, so your programs lose TPM access.
MSG
