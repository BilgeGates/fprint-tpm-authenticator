#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 The fprint-tpm-authenticator authors
"""Feeds fpta-signer malformed and out-of-order records, as a hostile client would."""

import os
import socket
import struct
import subprocess
import sys
import tempfile
import time

CBOR, MSG = 0x90, 0x83
MAX_MESSAGE = 7609
GET_INFO = bytes([0x04])
U2F_VERSION = bytes([0x00, 0x03, 0x00, 0x00])


def text(value):
    data = value.encode()
    assert len(data) < 24
    return bytes([0x60 + len(data)]) + data


def make_credential(rp):
    """authenticatorMakeCredential with the minimum members, in canonical CBOR."""
    return (b"\x01\xa4"
            + b"\x01\x58\x20" + b"\x11" * 32
            + b"\x02\xa1" + text("id") + text(rp)
            + b"\x03\xa2" + text("id") + b"\x41u" + text("name") + text("u")
            + b"\x04\x81\xa2" + text("alg") + b"\x26" + text("type") + text("public-key"))


def request(cmd, payload, cid=0x01020304):
    return b"R" + bytes([cmd]) + struct.pack(">I", cid) + payload


def start(signer, root):
    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    proc = subprocess.Popen(
        [signer, "--fd", str(child.fileno()), "--state-root", root, "--tcti",
         "swtpm:path=/nonexistent"],
        pass_fds=[child.fileno()], stderr=subprocess.PIPE)
    child.close()
    parent.settimeout(5)
    return parent, proc


def response(sock):
    while True:
        record = sock.recv(MAX_MESSAGE + 16)
        assert record, "signer closed the connection"
        if record[:1] == b"A":
            return record[1:]
        assert record[:1] in (b"K", b"O", b"S", b"E"), record[:1]


def ui_open(sock):
    while True:
        record = sock.recv(MAX_MESSAGE + 16)
        assert record and record[:1] != b"A", record[:2]
        if record[:1] == b"O":
            return record[2:].decode()


def expect_silence(sock):
    sock.settimeout(0.3)
    try:
        record = sock.recv(MAX_MESSAGE + 16)
    except TimeoutError:
        record = None
    sock.settimeout(5)
    assert record is None, f"unexpected record {record[:8]!r}"


def expect_only_keepalives(sock, seconds=0.5):
    deadline = time.monotonic() + seconds
    try:
        while (left := deadline - time.monotonic()) > 0:
            sock.settimeout(left)
            record = sock.recv(MAX_MESSAGE + 16)
            assert record[:1] == b"K", f"unexpected record {record[:8]!r}"
    except TimeoutError:
        pass
    sock.settimeout(5)


def assert_alive(sock):
    sock.send(request(CBOR, GET_INFO))
    reply = response(sock)
    assert reply[:1] == b"\x00" and b"FIDO_2_1" in reply, reply[:16]


def main():
    signer = sys.argv[1]
    with tempfile.TemporaryDirectory() as tmp:
        root = os.path.join(tmp, "state")
        os.mkdir(root, 0o755)
        sock, proc = start(signer, root)
        assert proc.wait(5) == 1, "accepted a state root readable by others"
        assert b"mode 0700" in proc.stderr.read()
        sock.close()

        os.chmod(root, 0o700)
        sock, proc = start(signer, root)
        assert_alive(sock)

        second, refused = start(signer, root)
        assert refused.wait(5) == 1, "two signers share one state directory"
        assert b"another signer" in refused.stderr.read()
        second.close()
        assert_alive(sock)

        hostile = [
            b"X",
            b"\xff" * 64,
            b"R",
            request(CBOR, b"")[:6],
            request(0x81, b"ping"),
            request(0x86, b"\x00" * 8),
            b"C\x01",
            b"C\x02",
            b"Y\x01",
            b"Y\x00",
            b"C\x01\x01",
            request(CBOR, b"\x04" + b"\x00" * (MAX_MESSAGE + 1)),
        ]
        for record in hostile:
            sock.send(record)
            expect_silence(sock)
        assert_alive(sock)

        # A cancel ends only the request it arrived in.
        for _ in range(2):
            sock.send(request(CBOR, make_credential("wait.example")))
            assert ui_open(sock) == "wait.example"
            sock.send(b"Y\x01")
            expect_only_keepalives(sock)
            sock.send(b"C\x01")
            assert response(sock) == b"\x2d"

        sock.send(request(CBOR, make_credential("wait.example")))
        assert ui_open(sock) == "wait.example"
        sock.send(b"Y\x00")
        assert response(sock) == b"\x27"

        sock.send(request(CBOR, make_credential("wait.example")))
        ui_open(sock)
        sock.send(b"Y\x01")
        sock.send(b"C\x02")
        assert response(sock) == b"\x27"

        sock.send(request(MSG, U2F_VERSION))
        assert response(sock) == b"U2F_V2\x90\x00"
        sock.send(request(MSG, b"\x00\x03"))
        assert response(sock) == b"\x67\x00"
        sock.send(request(CBOR, b"\x99"))
        reply = response(sock)
        assert len(reply) == 1 and reply != b"\x00", reply

        assert os.stat(os.path.join(root, str(os.getuid()))).st_mode & 0o077 == 0
        sock.close()
        assert proc.wait(5) == 0
    print("signer protocol: all checks passed")


if __name__ == "__main__":
    main()
