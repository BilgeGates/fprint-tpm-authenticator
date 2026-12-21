/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 The fprint-tpm-authenticator authors */
#ifndef FPTA_SIGNER_PROTO_H
#define FPTA_SIGNER_PROTO_H

#include "fpta/ctaphid.h"

/* One SOCK_SEQPACKET message per record, first byte is the type.
 *
 * fptad -> fpta-signer
 *   REQUEST   cmd (CTAPHID_CBOR or CTAPHID_MSG), cid (u32 BE), payload
 *   CANCEL    reason
 *   UI_READY  1 if the user may continue, 0 if refused in the window
 *
 * fpta-signer -> fptad
 *   KEEPALIVE status
 *   UI_OPEN   operation, RP ID
 *   UI_STATE  state, attempts left
 *   UI_CLOSE
 *   RESPONSE  payload
 */
enum {
    SP_REQUEST = 'R',
    SP_CANCEL = 'C',
    SP_UI_READY = 'Y',
    SP_KEEPALIVE = 'K',
    SP_UI_OPEN = 'O',
    SP_UI_STATE = 'S',
    SP_UI_CLOSE = 'E',
    SP_RESPONSE = 'A',
};

enum { SP_CANCEL_CLIENT = 1, SP_CANCEL_REFUSED = 2 };

#define SP_REQUEST_HEADER 6U
#define SP_MESSAGE_MAX (SP_REQUEST_HEADER + FPTA_MAX_MESSAGE)
#define SP_DEFAULT_SOCKET "/run/fpta-signer.sock"

#endif
