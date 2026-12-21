#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 The fprint-tpm-authenticator authors
#
# Disables one security check at a time in a copy of the tree and runs the
# end-to-end suites; each mutant must make a suite fail.
import os
import shutil
import subprocess
import sys
import tempfile

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

MUTANTS = [
    ('token permission check removed', 'src/ctap2_pin.c',
     '        (ctap->token.permissions & permission) == 0 ||\n',
     '        (permission & 0) != 0 ||\n'),
    ('token relying party binding removed', 'src/ctap2_pin.c',
     "        (ctap->token.rp_id[0] != '\\0' &&\n         (rp_id == NULL || strcmp(ctap->token.rp_id, rp_id) != 0))) {",
     '        (false && rp_id == NULL)) {'),
    ('token expiry ignored', 'src/ctap2_pin.c',
     '    if (ctap->token.valid && ctap2_now_ms() > ctap->token.expires_ms) {',
     '    if (false) {'),
    ('token not cleared after makeCredential', 'src/ctap2.c',
     '    st = user_presence(ctap, token_used, record.rp_id, op);\n    if (token_used) {\n        ctap2_token_clear(ctap);',
     '    st = user_presence(ctap, token_used, record.rp_id, op);\n    if (false) {\n        ctap2_token_clear(ctap);'),
    ('MAC length not checked', 'src/pin_uv.c',
     'if (!fpta_puv_protocol_ok(protocol) || mac_len != want ||',
     'if (!fpta_puv_protocol_ok(protocol) || mac_len < 16 ||'),
    ('MAC compared over 16 bytes for protocol two', 'src/pin_uv.c',
     'const bool ok = CRYPTO_memcmp(full, mac, want) == 0;',
     'const bool ok = CRYPTO_memcmp(full, mac, 16) == 0;'),
    ('peer point not validated', 'src/pin_uv.c',
     'const bool valid = ctx != NULL && EVP_PKEY_public_check(ctx) == 1;',
     'const bool valid = ctx != NULL;'),
    ('saltAuth not verified', 'src/ctap2_hmac.c',
     '    if (!fpta_puv_verify((uint8_t)protocol, shared->hmac_key, sizeof shared->hmac_key,',
     '    if (false && !fpta_puv_verify((uint8_t)protocol, shared->hmac_key, sizeof shared->hmac_key,'),
    ('salt length not checked', 'src/ctap2_hmac.c',
     '    if (*salt_len != 32 && *salt_len != 64) {', '    if (*salt_len == 0) {'),
    ('hmac-secret output without a touch', 'src/ctap2.c',
     'if (ctap->pending_hmac && (flags & FLAG_UP) && (cred.flags & FPTA_CRED_HMAC_SECRET)) {',
     'if (ctap->pending_hmac && (cred.flags & FPTA_CRED_HMAC_SECRET)) {'),
    ('hmac-secret output for any credential', 'src/ctap2.c',
     'if (ctap->pending_hmac && (flags & FLAG_UP) && (cred.flags & FPTA_CRED_HMAC_SECRET)) {',
     'if (ctap->pending_hmac && (flags & FLAG_UP)) {'),
    ('hmac-secret salts reused', 'src/ctap2_hmac.c',
     'ok = hmac256(cred_random, sizeof cred_random, salt + 32 * i, 32, outputs + 32 * i);',
     'ok = hmac256(cred_random, sizeof cred_random, salt, 32, outputs + 32 * i);'),
    ('credMgmt without pinUvAuthParam', 'src/ctap2_credmgmt.c',
     '    if (param == NULL) {\n        return ctap2_status(response, ST_PUAT_REQUIRED);',
     '    if (false) {\n        return ctap2_status(response, ST_PUAT_REQUIRED);'),
    ('credMgmt metadata with a bound token', 'src/ctap2_credmgmt.c',
     '        if (bound != NULL) {\n            return ctap2_status(response, ST_PIN_AUTH_INVALID);\n        }\n        return sub == SUB_METADATA',
     '        if (false) {\n            return ctap2_status(response, ST_PIN_AUTH_INVALID);\n        }\n        return sub == SUB_METADATA'),
    ('credMgmt checks cm permission as ga', 'src/ctap2_credmgmt.c',
     'param, PERM_CM, bound, msg,', 'param, PERM_GA | PERM_CM, bound, msg,'),
    ('unsupported token permission accepted', 'src/ctap2_pin.c',
     '    if ((permissions & ~(uint64_t)PERM_SUPPORTED) != 0) {', '    if (false) {'),
    ('makeCredential token without relying party', 'src/ctap2_pin.c',
     '    } else if (permissions & (PERM_MC | PERM_GA)) {', '    } else if (false) {'),
    ('zero-length pinUvAuthParam accepted as a token', 'src/ctap2.c',
     '    if (cbor_bytestring_length(param) == 0) {\n        return probe_pin(ctap, rp_id);',
     '    if (false) {\n        return probe_pin(ctap, rp_id);'),
    ('UV denial ignored when issuing a token', 'src/ctap2_pin.c',
     '    if (st != ST_OK) {\n        return ctap2_status(response, st);\n    }\n    if (sealed_len == 0) {',
     '    if (false) {\n        return ctap2_status(response, st);\n    }\n    if (sealed_len == 0) {'),
    ('credential flags ignored by version', 'src/credential.c',
     '    cred->flags = id[0] == 2 ? id[17] : 0;', '    cred->flags = 0;'),
    ('credential MAC check removed', 'src/credential.c',
     '    if (blob_len != len - prefix - CRED_MAC ||\n        !cred_mac(secret, rp_hash, id, len - CRED_MAC, mac) ||\n        CRYPTO_memcmp(mac, id + len - CRED_MAC, CRED_MAC) != 0) {',
     '    if (blob_len != len - prefix - CRED_MAC ||\n        !cred_mac(secret, rp_hash, id, len - CRED_MAC, mac) ||\n        false) {'),
    ('U2F key handle MAC check removed', 'src/credential.c',
     '    if (len <= CRED_V3_PREFIX + CRED_MAC || len > FPTA_U2F_HANDLE_MAX ||\n        !cred_mac(secret, rp_hash, id, len - CRED_MAC, mac) ||\n        CRYPTO_memcmp(mac, id + len - CRED_MAC, CRED_MAC) != 0) {',
     '    if (len <= CRED_V3_PREFIX + CRED_MAC || len > FPTA_U2F_HANDLE_MAX ||\n        !cred_mac(secret, rp_hash, id, len - CRED_MAC, mac) ||\n        false) {'),
    ('deleted record kept', 'src/store.c',
     '           unlinkat(store->rk_dir, name, 0) == 0 && fsync(store->rk_dir) == 0;',
     '           fsync(store->rk_dir) == 0;'),
    ('credMgmt next not bound to its channel', 'src/ctap2_credmgmt.c',
     'if (ctap->cm_mode != mode || cid != ctap->cm_cid || ctap->cm_index >= ctap->cm_count ||',
     'if (ctap->cm_mode != mode || cid == 0 || ctap->cm_index >= ctap->cm_count ||'),
    ('credMgmt next without a deadline', 'src/ctap2_credmgmt.c',
     '        ctap2_now_ms() > ctap->cm_deadline) {', '        false) {'),
    ('updateUser accepts another user id', 'src/ctap2_credmgmt.c',
     '        memcmp(cbor_bytestring_handle(id), rk->user_id, rk->user_id_len) != 0) {',
     '        false) {'),
    ('credProtect level ignored', 'src/ctap2.c',
     '    return uv || level == 1 || (level == 2 && allow_list);',
     '    return uv || level >= 1 || allow_list;'),
    ('credProtect level 2 visible without an allow list', 'src/ctap2.c',
     '    return uv || level == 1 || (level == 2 && allow_list);',
     '    return uv || level == 1 || (level == 2 && (allow_list || !allow_list));'),
    ('credProtect not stored in the credential', 'src/ctap2.c',
     '                     ((uint8_t)ext->protect << FPTA_CRED_PROTECT_SHIFT));',
     '                     0U);'),
    ('discoverable credentials not filtered by credProtect', 'src/ctap2.c',
     '            cred_visible(cred.flags, uv, false)) {',
     '            cred_visible(cred.flags, true, false) && (uv || !uv)) {'),
    ('credProtect level out of range accepted', 'src/ctap2.c',
     '        if (level < 1 || level > 3) {', '        if (level < 1) {'),
    ('largeBlobs write without pinUvAuthParam check', 'src/ctap2_largeblob.c',
     '    return ctap2_token_check(ctap, protocol, param, PERM_LBW, ctap->token.rp_id, msg, sizeof msg);',
     '    (void)ctap2_token_check(ctap, protocol, param, PERM_LBW, ctap->token.rp_id, msg, sizeof msg);\n    return ST_OK;'),
    ('largeBlobs write with another permission', 'src/ctap2_largeblob.c',
     'param, PERM_LBW, ctap->token.rp_id,', 'param, PERM_CM, ctap->token.rp_id,'),
    ('largeBlobs array digest not checked', 'src/ctap2_largeblob.c',
     '    if (CRYPTO_memcmp(digest, ctap->lb_pending + len - 16, 16) != 0) {', '    if (false) {'),
    ('largeBlobs fragment order not checked', 'src/ctap2_largeblob.c',
     '        if (ctap->lb_expected == 0 || offset != ctap->lb_next) {',
     '        if (ctap->lb_expected == 0) {'),
    ('largeBlobs fragment past the declared length', 'src/ctap2_largeblob.c',
     '    if (offset + part > ctap->lb_expected) {', '    if (false) {'),
    ('largeBlobKey without a touch', 'src/ctap2.c',
     '    if (ok && ctap->pending_large_blob_key && flags != 0 &&',
     '    if (ok && ctap->pending_large_blob_key &&'),
    ('largeBlobKey for a non-resident credential', 'src/ctap2.c',
     '(ext.large_blob_key && !opt.rk)', 'false'),
    ('U2F register without verification', 'src/u2f.c',
     '    const unsigned sw = verify(u2f, app, FPTA_OP_REGISTER);\n    if (sw != SW_NO_ERROR) {',
     '    const unsigned sw = verify(u2f, app, FPTA_OP_REGISTER);\n    if (false) {'),
    ('U2F authenticate without verification', 'src/u2f.c',
     '    if (presence) {\n        const unsigned sw = verify(u2f, app, FPTA_OP_SIGN_IN);',
     '    if (false) {\n        const unsigned sw = verify(u2f, app, FPTA_OP_SIGN_IN);'),
    ('U2F check-only signs', 'src/u2f.c',
     '    if (a->p1 == CHECK_ONLY) {', '    if (false) {'),
    ('U2F refusal reported as not yet satisfied', 'src/u2f.c',
     '    default:\n        return SW_COMMAND_NOT_ALLOWED;',
     '    default:\n        return SW_CONDITIONS_NOT_SATISFIED;'),
    ('signer processes oversized records', 'src/signer.c',
     '            (size_t)n > sizeof msg ||', '            false ||'),
    ('signer accepts a state root readable by others', 'src/signer.c',
     '        (st.st_mode & 077) != 0) {', '        false) {'),
    ('signer carries a cancel into the next request', 'src/signer.c',
     '        p->cancelled = p->refused = false;\n', ''),
]


def run(cmd, cwd):
    return subprocess.run(cmd, cwd=cwd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode


def main():
    work = tempfile.mkdtemp(prefix='fpta-mutants.')
    build = os.path.join(work, 'build')
    tree = os.path.join(work, 'tree')
    caught = tried = 0
    only = sys.argv[1:]
    for name, path, old, new in MUTANTS:
        if only and name not in only:
            continue
        shutil.rmtree(tree, ignore_errors=True)
        shutil.copytree(SRC, tree, ignore=shutil.ignore_patterns('.git', 'build*'))
        target = os.path.join(tree, path)
        text = open(target).read()
        if text.count(old) != 1:
            print(f'STALE    {name}: pattern not found once')
            tried += 1
            continue
        open(target, 'w').write(text.replace(old, new))
        if not os.path.isdir(build):
            run(['cmake', '-S', tree, '-B', build, '-DFPTA_BUILD_PROMPT=OFF'], work)
        if run(['cmake', '--build', build, '-j'], work) != 0:
            print(f'NO BUILD {name}')
            tried += 1
            continue
        failed = run(['ctest', '--test-dir', build, '-R', 'e2e|ctap21|ctaphid|signer'], work) != 0
        caught += failed
        tried += 1
        print(f"{'caught  ' if failed else 'SURVIVED'} {name}", flush=True)
    shutil.rmtree(work, ignore_errors=True)
    print(f'{caught} of {tried} mutants caught')
    return 0 if caught == tried else 1


if __name__ == '__main__':
    sys.exit(main())
