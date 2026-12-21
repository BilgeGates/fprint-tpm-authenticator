#!/usr/bin/env bash
# shellcheck disable=SC2319  # $? reports the preceding test
# SPDX-License-Identifier: GPL-3.0-or-later
# Sign-in across system suspend and while another client holds the reader.
set -uo pipefail
log="$HOME/fpta-sleep-check.log"
cycles=${FPTA_SLEEP_CYCLES:-3}
sleep_s=${FPTA_SLEEP_SECONDS:-25}

main() {
    local results=() failed=0 dev="" work node
    work=$(mktemp -d)
    trap 'rm -rf "$work"' RETURN
    report() {
        if (( $1 == 0 )); then results+=("✅ $2"); else results+=("❌ $2"); failed=1; fi
    }
    ask() {
        echo
        echo ">>> $1"
        read -r -p ">>> press Enter when ready " </dev/tty
    }
    slept() { cat /sys/power/suspend_stats/success; }
    suspend_now() {
        local before
        before=$(slept)
        sudo rtcwake -m no -s "$sleep_s" >/dev/null || return 2
        systemctl suspend || return 2
        local t=0
        while (( $(slept) == before && t < sleep_s + 30 )); do sleep 1; (( t++ )); done
        sleep 5
        (( $(slept) > before ))
    }
    sign_in() {
        fido2-assert -G -i "$work/assert.in" -o "$work/$1.out" "$dev" 2>"$work/$1.err" &&
            fido2-assert -V -i "$work/$1.out" "$work/pub.pem" es256
    }
    wait_pid() {
        local pid=$1 limit=$2 t=0
        while kill -0 "$pid" 2>/dev/null && (( t < limit )); do sleep 1; (( t++ )); done
        if kill -0 "$pid" 2>/dev/null; then kill "$pid"; wait "$pid" 2>/dev/null; return 124; fi
        wait "$pid"
    }

    for node in /sys/class/hidraw/hidraw*; do
        grep -q '^HID_NAME=fpta ' "$node/device/uevent" 2>/dev/null && dev="/dev/${node##*/}"
    done
    [[ -n $dev ]]; report $? "virtual security key exists ${dev}"
    command -v rtcwake >/dev/null; report $? "rtcwake is available"
    grep -q -- '- #' <<<"$(fprintd-list "$USER")"; report $? "a fingerprint is enrolled"
    (( failed )) && { printf '%s\n' "${results[@]}"; return 1; }

    echo "Suspend needs root once, for the RTC wake alarm."
    sudo -v || return 1

    { head -c 32 /dev/urandom | base64; echo fpta.test; echo sleepcheck
      head -c 16 /dev/urandom | base64; } >"$work/cred.in"
    ask "REGISTER: one touch with your ENROLLED finger."
    if ! fido2-cred -M -i "$work/cred.in" -o "$work/cred.out" "$dev" es256 ||
       ! fido2-cred -V -v -i "$work/cred.out" -o "$work/cred.pub" es256; then
        report 1 "registration before the test"
        printf '%s\n' "${results[@]}"
        return 1
    fi
    { head -c 32 /dev/urandom | base64; echo fpta.test; head -n 1 "$work/cred.pub"; } >"$work/assert.in"
    tail -n +2 "$work/cred.pub" >"$work/pub.pem"
    local pid_before
    pid_before=$(systemctl --user show -p MainPID --value fptad.service)

    local i status
    for (( i = 1; i <= cycles; i++ )); do
        echo
        echo "=== Idle suspend $i/$cycles: the laptop sleeps for ${sleep_s} s and wakes itself."
        suspend_now
        status=$?
        if (( status != 0 )); then
            report 1 "idle suspend $i: system did not sleep (see journalctl -k -b | grep -i 'abort\|wakeup')"
            continue
        fi
        ask "IDLE SUSPEND $i, SIGN IN: one touch with your ENROLLED finger."
        sign_in "idle$i"; report $? "idle suspend $i: sign-in after wake-up, signature verifies"
    done

    echo
    echo "=== Suspend while a sign-in waits for the finger."
    ask "Do NOT touch the sensor until asked. The request starts, then the laptop sleeps."
    fido2-assert -G -i "$work/assert.in" -o "$work/pending.out" "$dev" 2>"$work/pending.err" &
    local apid=$!
    sleep 3
    suspend_now
    status=$?
    if (( status != 0 )); then
        kill "$apid" 2>/dev/null; wait "$apid" 2>/dev/null
        report 1 "pending request: system did not sleep"
    else
        echo ">>> Awake. If the confirmation window is still open, touch with your ENROLLED finger."
        echo ">>> If it is gone, do nothing. Waiting up to 45 s."
        wait_pid "$apid" 45
        status=$?
        (( status != 124 )); report $? "pending request: finishes after wake-up instead of hanging (exit $status)"
        ask "PENDING REQUEST, NEXT SIGN-IN: one touch with your ENROLLED finger."
        sign_in after_pending; report $? "next sign-in after the interrupted request works"
    fi

    echo
    echo "=== Reader held by another client, as by a lock screen."
    fprintd-verify >"$work/holder.log" 2>&1 &
    local hpid=$!
    sleep 2
    echo ">>> Do NOT touch the sensor. Waiting up to 40 s for the request to give up."
    fido2-assert -G -i "$work/assert.in" -o "$work/busy.out" "$dev" 2>"$work/busy.err" &
    apid=$!
    wait_pid "$apid" 40
    status=$?
    kill "$hpid" 2>/dev/null; wait "$hpid" 2>/dev/null
    (( status != 0 && status != 124 ))
    report $? "busy reader: request fails cleanly, no signature, no hang (exit $status)"
    sleep 2
    ask "BUSY READER, NEXT SIGN-IN: one touch with your ENROLLED finger."
    sign_in after_busy; report $? "sign-in works once the reader is free"

    [[ $(systemctl --user show -p MainPID --value fptad.service) == "$pid_before" ]]
    report $? "fptad kept running through all steps (no crash or restart)"

    echo
    echo "===== RESULT ====="
    printf '%s\n' "${results[@]}"
    (( failed )) && echo "Logs: journalctl --user-unit fptad --since -15min; sudo journalctl -u 'fpta-signer@*' -u fprintd --since -15min"
    return "$failed"
}

main 2>&1 | tee "$log"
exit "${PIPESTATUS[0]}"
