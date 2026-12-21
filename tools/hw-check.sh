#!/usr/bin/env bash
# shellcheck disable=SC2319  # $? reports the preceding test
# SPDX-License-Identifier: GPL-3.0-or-later
# Registration, sign-in, U2F and wrong-finger rejection on real hardware.
set -uo pipefail
log="$HOME/fpta-hw-check.log"

main() {
    local results=() failed=0 dev="" work
    work=$(mktemp -d)
    trap 'rm -rf "$work"' RETURN
    report() {
        if (( $1 == 0 )); then results+=("✅ $2"); else results+=("❌ $2"); failed=1; fi
    }
    skip() { results+=("⏭  $1 (not run: an earlier step failed)"); failed=1; }
    # The reader events are logged by fpta-signer, a system service.
    journal() { sudo journalctl -u 'fpta-signer@*' --no-pager "$@" 2>/dev/null; }
    mark() { journal -n 0 --show-cursor | sed -n 's/^-- cursor: //p'; }
    events() {
        sleep 1
        local range=(--since '-1min')
        [[ -n "$1" ]] && range=(--after-cursor "$1")
        journal "${range[@]}" -o short-precise | grep 'fingerprint reader:'
    }
    show() {
        echo "--- reader events in this step:"
        if [[ -n "$1" ]]; then echo "$1"; else echo "(none found in the journal)"; fi
    }
    ask() {
        echo
        echo ">>> $1"
        read -r -p ">>> press Enter when ready " </dev/tty
    }

    echo "sudo is used only to read the fpta-signer log."
    sudo -v || return 1
    ! grep -qx tss <<<"$(id -nG | tr ' ' '\n')"
    report $? "this session has no TPM access (not in tss)"
    [[ ! -e "$HOME/.local/share/fpta/secret" ]]
    report $? "no secret left in ~/.local/share/fpta (migrated and removed)"
    id -u fpta >/dev/null 2>&1; report $? "system user fpta exists"
    sudo setpriv --reuid=fpta --regid=fpta --groups=tss /usr/lib/fpta/fpta-signer --check >/dev/null
    report $? "the signer can use the TPM"
    grep -q -- '- #' <<<"$(fprintd-list "$USER")"; report $? "a fingerprint is enrolled"
    systemctl is-active --quiet fpta-broker.socket; report $? "broker socket is active"
    systemctl is-active --quiet fpta-signer.socket; report $? "signer socket is active"
    systemctl --user restart fptad.service; sleep 2
    systemctl --user is-active --quiet fptad.service; report $? "user service is running"

    for node in /sys/class/hidraw/hidraw*; do
        grep -q '^HID_NAME=fpta ' "$node/device/uevent" 2>/dev/null && dev="/dev/${node##*/}"
    done
    [[ -n "$dev" ]]; report $? "virtual security key exists ${dev}"
    if [[ -n "$dev" ]]; then
        [[ -r "$dev" && -w "$dev" ]]; report $? "your user can open $dev (what the browser needs)"
        fido2-token -I "$dev" >"$work/info"; report $? "device answers getInfo"
        grep -q 'U2F_V2, FIDO_2_0, FIDO_2_1' "$work/info"
        report $? "versions U2F_V2, FIDO_2_0, FIDO_2_1"
        grep -q 'credProtect, hmac-secret, largeBlobKey' "$work/info"
        report $? "extensions credProtect, hmac-secret, largeBlobKey"

        { head -c 32 /dev/urandom | base64; echo fpta.test; echo hwcheck
          head -c 16 /dev/urandom | base64; } >"$work/cred.in"
        local at seen status registered=0 signed=0

        ask "STEP 1, REGISTER: use your ENROLLED finger. One touch, then lift it."
        at=$(mark)
        fido2-cred -M -i "$work/cred.in" -o "$work/cred.out" "$dev" es256
        status=$?
        show "$(events "$at")"
        report $status "registration with the enrolled finger"
        if (( status == 0 )); then
            fido2-cred -V -v -i "$work/cred.out" -o "$work/cred.pub" es256
            status=$?
            report $status "registration signature verifies, user-verified flag set"
            (( status == 0 )) && registered=1
        else
            skip "registration signature"
        fi

        if (( registered )); then
            { head -c 32 /dev/urandom | base64; echo fpta.test; head -n 1 "$work/cred.pub"; } \
                >"$work/assert.in"
            tail -n +2 "$work/cred.pub" >"$work/pub.pem"
            ask "STEP 2, SIGN IN: use your ENROLLED finger. One touch, then lift it."
            at=$(mark)
            fido2-assert -G -i "$work/assert.in" -o "$work/assert.out" "$dev"
            status=$?
            show "$(events "$at")"
            report $status "sign-in with the enrolled finger"
            if (( status == 0 )); then
                fido2-assert -V -v -i "$work/assert.out" "$work/pub.pem" es256
                status=$?
                report $status "sign-in signature verifies"
                (( status == 0 )) && signed=1
            else
                skip "sign-in signature"
            fi
        else
            skip "sign-in"
        fi

        if (( signed )); then
            { head -c 32 /dev/urandom | base64; echo fpta.u2f; echo hwcheck
              head -c 16 /dev/urandom | base64; } >"$work/u2f.in"
            ask "STEP 3, U2F REGISTER: use your ENROLLED finger. One touch, then lift it."
            fido2-cred -M -u -i "$work/u2f.in" -o "$work/u2f.out" "$dev" es256 &&
                fido2-cred -V -i "$work/u2f.out" -o "$work/u2f.pub" es256 &&
                grep -q fido-u2f "$work/u2f.out"
            status=$?
            report $status "U2F registration, self-signed attestation verifies"
            if (( status == 0 )); then
                { head -c 32 /dev/urandom | base64; echo fpta.u2f; head -n 1 "$work/u2f.pub"; } \
                    >"$work/u2f-assert.in"
                tail -n +2 "$work/u2f.pub" >"$work/u2f.pem"
                ask "STEP 4, U2F SIGN IN: use your ENROLLED finger. One touch, then lift it."
                fido2-assert -G -u -p -i "$work/u2f-assert.in" -o "$work/u2f-assert.out" "$dev" &&
                    fido2-assert -V -p -i "$work/u2f-assert.out" "$work/u2f.pem" es256
                report $? "U2F sign-in signature verifies"
            else
                skip "U2F sign-in"
            fi

            ask "STEP 5, WRONG FINGER: use ONLY a NOT enrolled finger, up to 3 touches,
>>> lifting it each time. NEVER the enrolled finger."
            at=$(mark)
            fido2-assert -G -i "$work/assert.in" -o "$work/wrong.out" "$dev" 2>"$work/wrong.err"
            status=$?
            command cat "$work/wrong.err"
            seen=$(events "$at")
            show "$seen"
            if (( status == 0 )); then
                report 1 "wrong finger is rejected (A SIGNATURE WAS ISSUED: see step 3 events)"
            elif grep -q FIDO_ERR_OPERATION_DENIED "$work/wrong.err" &&
                 grep -q 'verify-no-match' <<<"$seen" &&
                 ! grep -qE 'verify-match$' <<<"$seen"; then
                report 0 "wrong finger is rejected"
            else
                report 1 "wrong finger test is INCONCLUSIVE (no proven rejection)"
            fi
        else
            skip "wrong finger rejection"
        fi
    fi
    echo
    echo "===== RESULT ====="
    printf '%s\n' "${results[@]}"
    (( failed )) && echo "Service log: sudo journalctl -u 'fpta-signer@*' --since -5min"
    return "$failed"
}

main 2>&1 | tee "$log"
exit "${PIPESTATUS[0]}"
