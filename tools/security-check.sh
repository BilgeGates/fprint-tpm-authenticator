#!/usr/bin/env bash
# shellcheck disable=SC2319  # $? reports the preceding test
# SPDX-License-Identifier: GPL-3.0-or-later
# Permission, isolation and hostile-input checks of an installed system.
set -uo pipefail
log="$HOME/fpta-security-check.log"

main() {
    local results=() failed=0 dev="" node pid state acl
    report() {
        if (( $1 == 0 )); then results+=("✅ $2"); else results+=("❌ $2"); failed=1; fi
    }

    [[ $(stat -c '%U %a' /dev/uhid) == "root 600" ]]
    report $? "/dev/uhid is root-only (no user can create input devices)"

    # A restarted fptad needs a moment, or RestartSec, to get its device back.
    for _ in {1..20}; do
        for node in /sys/class/hidraw/hidraw*; do
            grep -q '^HID_NAME=fpta ' "$node/device/uevent" 2>/dev/null && dev="/dev/${node##*/}"
        done
        [[ -n $dev && -r $dev ]] && break
        sleep 0.5
    done
    if [[ -z $dev ]]; then
        report 1 "virtual security key not found: start fptad first"
    else
        (( (8#$(stat -c '%a' "$dev") & 7) == 0 ))
        report $? "$dev is not accessible to other users"
        acl=$(getfacl -p "$dev" 2>/dev/null | grep -E '^user:[^:]+:')
        [[ -z $acl ]] || ! grep -qv "^user:$USER:" <<<"$acl"
        report $? "$dev ACL grants only you"
        grep -q '^HID_ID=0006:00000000:00000000$' "/sys/class/hidraw/${dev##*/}/device/uevent"
        report $? "device is on the virtual bus and claims no USB ID"
        # fptad connects to the signer on the first request.
        fido2-token -I "$dev" >/dev/null
        report $? "authenticator answers getInfo"
    fi

    echo "sudo is used to inspect the signer's files and process."
    sudo -v || return 1
    ! grep -qx tss <<<"$(id -nG | tr ' ' '\n')"
    report $? "your session is not in the tss group"
    ! (: <>/dev/tpmrm0) 2>/dev/null
    report $? "your programs cannot open the TPM"
    ! ls /var/lib/fpta >/dev/null 2>&1
    report $? "your programs cannot read the signer state"
    state=/var/lib/fpta
    [[ $(sudo stat -c '%U %a' "$state" "$state/$(id -u)" 2>/dev/null | sort -u) == "fpta 700" ]]
    report $? "signer state is owned by fpta, mode 0700"
    [[ -z $(sudo find "$state" -perm /077 2>/dev/null) ]]
    report $? "no signer file is readable by others"
    [[ ! -e ${XDG_DATA_HOME:-$HOME/.local/share}/fpta/secret ]]
    report $? "no old secret left in your home directory"
    ! grep -qE 'tss2|libcrypto|libcbor' <<<"$(ldd /usr/bin/fptad)"
    report $? "fptad links no TPM, crypto or CBOR library"

    local running
    running=$(systemctl show -p ExecMainStartTimestampMonotonic --value fpta-broker.service)
    [[ -z $running || $running == 0 ||
       $(stat -c %Y /usr/lib/fpta/fpta-broker) -le $(( $(date +%s) - ($(cut -d. -f1 /proc/uptime) - running / 1000000) )) ]]
    report $? "the running broker is the installed version (restart it after an upgrade)"

    pid=$(systemctl --user show -p MainPID --value fptad.service)
    if [[ -n $pid && $pid != 0 ]]; then
        ! cat "/proc/$pid/environ" >/dev/null 2>&1
        report $? "other programs of yours cannot read fptad memory (non-dumpable)"
        [[ $(awk '/^Max core file size/ {print $5}' "/proc/$pid/limits" 2>/dev/null) == 0 ]]
        report $? "fptad never writes core dumps"
    else
        report 1 "fptad is not running"
    fi

    pid=$(pgrep -u fpta -x fpta-signer | head -n 1)
    if [[ -n $pid ]]; then
        [[ $(sudo stat -c %U "/proc/$pid/environ" 2>/dev/null) == root ]]
        report $? "fpta-signer is non-dumpable"
        [[ $(sudo awk '/^Max core file size/ {print $5}' "/proc/$pid/limits") == 0 ]]
        report $? "fpta-signer never writes core dumps"
    else
        report 1 "no fpta-signer process (use the key once, then rerun)"
    fi

    local score
    score=$(systemd-analyze security fpta-signer@check.service 2>/dev/null |
        sed -n 's/.*exposure level for fpta-signer@check.service: \([0-9.]*\).*/\1/p')
    [[ -n $score ]] && awk -v s="$score" 'BEGIN { exit !(s < 1.5) }'
    report $? "signer sandbox exposure below 1.5 (got ${score:-unknown})"
    score=$(systemd-analyze security --user fptad.service 2>/dev/null | sed -n 's/.*exposure level for fptad.service: \([0-9.]*\).*/\1/p')
    [[ -n $score ]] && awk -v s="$score" 'BEGIN { exit !(s < 2.0) }'
    report $? "fptad sandbox exposure below 2.0 (got ${score:-unknown})"
    score=$(systemd-analyze security fpta-broker.service 2>/dev/null | sed -n 's/.*exposure level for fpta-broker.service: \([0-9.]*\).*/\1/p')
    [[ -n $score ]] && awk -v s="$score" 'BEGIN { exit !(s < 2.0) }'
    report $? "broker sandbox exposure below 2.0 (got ${score:-unknown})"

    python3 -I - <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
s.settimeout(3)
s.connect("/run/fpta-broker.sock")
try:
    s.send(bytes(64))
    sys.exit(0 if s.recv(64) == b"" else 1)
except (ConnectionResetError, BrokenPipeError):
    sys.exit(0)
except socket.timeout:
    sys.exit(1)
PY
    report $? "a second program cannot take over the broker while fptad is connected"

    python3 -I - <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
s.settimeout(3)
s.connect("/run/fpta-signer.sock")
try:
    sys.exit(0 if s.recv(64) == b"" else 1)
except ConnectionResetError:
    sys.exit(0)
except socket.timeout:
    sys.exit(1)
PY
    report $? "a second program is refused by the signer while fptad is connected"

    if [[ -n $dev ]]; then
        echo "--- sending 20000 hostile HID reports to $dev"
        python3 -I - "$dev" <<'PY'
import os, random, sys, time
fd = os.open(sys.argv[1], os.O_RDWR)
rng = random.Random(1)
def send(report):
    os.write(fd, b"\0" + report)
def recv_all():
    out = []
    while True:
        import select
        r, _, _ = select.select([fd], [], [], 0.02)
        if not r:
            return out
        out.append(os.read(fd, 64))
send(b"\xff\xff\xff\xff\x86\x00\x08" + b"12345678" + bytes(49))
time.sleep(0.2)
replies = recv_all()
cid = next(r[15:19] for r in replies if r[4] == 0x86 and r[7:15] == b"12345678")
for i in range(20000):
    kind = rng.randrange(6)
    if kind == 0:   # garbage on random channels
        report = bytes(rng.randrange(256) for _ in range(64))
    elif kind == 1: # huge declared length, never completed
        report = cid + b"\x90\xff\xff" + bytes(57)
    elif kind == 2: # continuation out of order
        report = cid + bytes([rng.randrange(128)]) + bytes(59)
    elif kind == 3: # random CBOR body for getInfo/makeCredential/getAssertion/reset
        body = bytes([rng.choice([1, 2, 4, 7, 8, 0x40])]) + bytes(rng.randrange(256) for _ in range(40))
        report = cid + b"\x90" + len(body).to_bytes(2, "big") + body + bytes(57 - len(body))
    elif kind == 4: # unknown commands
        report = cid + bytes([0x80 | rng.randrange(128), 0, 1]) + bytes(57)
    else:           # INIT storms
        report = b"\xff\xff\xff\xff\x86\x00\x08" + os.urandom(8) + bytes(49)
    send(report)
    if i % 200 == 0:
        recv_all()
recv_all()
PY
        report $? "hostile reports sent without breaking the device node"
        sleep 1
        grep -q FIDO_2_0 <<<"$(fido2-token -I "$dev")"
        report $? "authenticator still answers normally afterwards"
        systemctl --user is-active --quiet fptad.service
        report $? "fptad survived (no crash or restart)"
        [[ $(systemctl --user show -p NRestarts --value fptad.service) == 0 ]]
        report $? "fptad restart counter is still 0"
    fi

    echo
    read -r -p "Optional: test that ANOTHER user is refused by the broker (uses sudo -u nobody). Run it? [y/N] " answer </dev/tty
    if [[ $answer == [yY] ]]; then
        sudo -u nobody python3 -I -c '
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
s.settimeout(3)
s.connect("/run/fpta-broker.sock")
try:
    sys.exit(0 if s.recv(64) == b"" else 1)
except ConnectionResetError:
    sys.exit(0)
except socket.timeout:
    sys.exit(1)'
        report $? "another user is refused by the broker"
    fi

    # One signer serves a user at a time, so fptad has to let go of it first.
    systemctl --user stop fptad.service
    sleep 1
    python3 -I - <<'PY'
import socket, struct, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
s.settimeout(5)
s.connect("/run/fpta-signer.sock")
for record in (b"X", b"R", b"C\x01", b"Y\x01", b"R\x90" + bytes(4), b"R\x90" + bytes(8000)):
    s.send(record)
s.send(b"R\x90" + struct.pack(">I", 1) + b"\x04")
while True:
    reply = s.recv(8192)
    if reply[:1] == b"A":
        sys.exit(0 if reply[1:2] == b"\x00" and b"FIDO_2_1" in reply else 1)
PY
    report $? "the signer ignores malformed records and still answers"
    systemctl --user start fptad.service
    sleep 1
    systemctl --user is-active --quiet fptad.service
    report $? "fptad runs again after the signer test"

    echo
    echo "===== RESULT ====="
    printf '%s\n' "${results[@]}"
    return "$failed"
}

main 2>&1 | tee "$log"
exit "${PIPESTATUS[0]}"
