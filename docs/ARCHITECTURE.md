# Architecture

## Overview

```text
 Browser / libfido2
        │  hidraw (64-byte HID reports)
        ▼
 Linux UHID ── virtual bus, FIDO usage page 0xF1D0, no USB vendor/product ID
        │  /dev/uhid
        ▼
 fpta-broker          root, socket-activated, sandboxed, no capabilities
        │  SOCK_SEQPACKET  /run/fpta-broker.sock
        ▼
 fptad                user service, sandboxed, no TPM, crypto or CBOR library
   ├── CTAPHID        channels, fragmentation, keepalive, cancel
   └── prompt    ──► session D-Bus ──► fpta-prompt (window)
        │  SOCK_SEQPACKET  /run/fpta-signer.sock
        ▼
 fpta-signer          system user fpta, one process per connection, sandboxed
   ├── CTAP2 / U2F    bounded CBOR and APDU parsing, authenticator commands
   ├── store          /var/lib/fpta/<uid>
   ├── TPM       ──► /dev/tpmrm0 (tpm2-tss ESAPI)
   └── verifier  ──► system D-Bus ──► fprintd ──► libfprint ──► sensor
```

## Components

| Component | Source | Privilege | Responsibility |
| --- | --- | --- | --- |
| `fpta-broker` | `src/broker.c` | root | Creates one HID device with a fixed FIDO report descriptor and relays reports to one client |
| CTAPHID | `src/ctaphid.c` | user | Channel allocation, message reassembly and fragmentation, timeouts, `CANCEL` |
| Relay | `src/main.c` | user | Event loop, forwards requests and cancellation to the signer, keepalives |
| Window client | `src/prompt.c` | user | Opens and updates the window, falls back to a notification |
| Window | `src/prompt/main.cpp` | user | Qt 6 confirmation window, D-Bus activated |
| Signer | `src/signer.c` | `fpta` | Peer credentials, per-user state, signer protocol, process hardening |
| CTAP2 | `src/ctap2.c` | `fpta` | `getInfo`, `makeCredential`, `getAssertion`, `getNextAssertion`, `selection`, dispatch, extensions |
| clientPIN | `src/ctap2_pin.c` | `fpta` | Key agreement, UV retries, `pinUvAuthToken` from the fingerprint and its checks |
| PIN/UV auth protocols | `src/pin_uv.c` | `fpta` | ECDH P-256, key derivation, AES-256-CBC and HMAC for protocols one and two |
| hmac-secret | `src/ctap2_hmac.c` | `fpta` | Salt decryption and output for the extension |
| Credential management | `src/ctap2_credmgmt.c` | `fpta` | Metadata, listing, renaming and deleting passkeys |
| Large blobs | `src/ctap2_largeblob.c` | `fpta` | `authenticatorLargeBlobs` and `largeBlobKey` |
| U2F | `src/u2f.c` | `fpta` | `VERSION`, `REGISTER`, `AUTHENTICATE` over `CTAPHID_MSG` |
| CBOR | `src/cbor_util.c` | `fpta` | Structural bounds check before parsing, duplicate keys, typed accessors and builders |
| Credential IDs | `src/credential.c` | `fpta` | Wraps the TPM key blob with an HMAC bound to the relying party |
| Store | `src/store.c` | `fpta` | Persistent state in `/var/lib/fpta/<uid>` |
| TPM | `src/tpm.c` | `fpta` (`tss` group) | Primary key, credential keys, ES256 signatures |
| Verifier | `src/uv_fprintd.c` | `fpta` | Fingerprint verification of the connected user; drives the window through `fptad` |

The CTAPHID, CTAP2, CBOR and credential layers perform no I/O of their own, so tests can drive them
directly.

## Privilege separation

Write access to `/dev/uhid` allows creating any HID device, including a keyboard.
Granting it to the user would grant it to every program the user runs. The broker
keeps that descriptor and exposes only FIDO reports:

- one device with a fixed report descriptor, on the virtual bus, without a USB ID;
- one client at a time; further connections are closed;
- the client must be the user active on a seat (`SO_PEERCRED`, `sd_uid_get_seats`);
  the device is removed when that user is no longer active;
- reports must be exactly 64 bytes; anything else disconnects the client.

The broker holds no keys and parses no CTAP messages.

### Signer

Until 0.2.0 the daemon ran as the user with `tss` membership, so every program of
the user could read the secret and use the TPM keys without a fingerprint. Now
`fpta-signer.socket` (`Accept=yes`) starts one `fpta-signer@.service` instance per
connection, as the system user `fpta`:

- the client is the uid from `SO_PEERCRED`; root is refused, and only
  `/var/lib/fpta/<uid>` is opened. The state root must belong to the signer with
  mode 0700;
- the whole CTAP2 and U2F engine runs here, so tokens, shared secrets and the store
  secret never leave the process; it is non-dumpable and writes no core files;
- fingerprint verification claims the reader for the connected user's name, and
  only while that user is active on a seat;
- `fptad` relays bytes, shows the window and reports cancellation. It cannot
  approve a request: the window only answers whether the user cancelled.

Records on the socket, one per `SOCK_SEQPACKET` message:

| Direction | Record | Content |
| --- | --- | --- |
| fptad → signer | `R` | command (`CBOR` or `MSG`), channel ID, payload |
| fptad → signer | `C` | cancel: 1 by the client, 2 refused in the window |
| fptad → signer | `Y` | 1 the user may continue, 0 refused in the window |
| signer → fptad | `K` | keepalive status |
| signer → fptad | `O`, `S`, `E` | open, update and close the window |
| signer → fptad | `A` | response |

The signer ignores records of unknown type, short requests and records longer than
the largest message (detected with `MSG_TRUNC`). A cancel applies only to the request
it arrives in.

## Request flow

1. The browser sends a CTAPHID message; the broker forwards each report.
2. `fptad` reassembles it (at most 7,609 bytes, 500 ms between fragments) and sends
   it to the signer, which parses the CBOR request after a structural bounds check.
3. For `makeCredential` and `getAssertion`, the signer calls `fprintd` with a fresh
   system-bus connection pinned to the service's unique name. Up to three attempts
   are allowed within 30 seconds. Keepalives are sent every 100 ms and `CANCEL`
   aborts the verification and releases the reader.
   A client may instead first ask for a `pinUvAuthToken`; see below.
4. On a match the TPM signs `SHA-256(authenticatorData || clientDataHash)`.
5. The signature counter is stored durably before the response is sent.

## CTAP 2.1

fpta has no PIN. `clientPIN` offers only `getKeyAgreement`, `getUVRetries` and
`getPinUvAuthTokenUsingUvWithPermissions`; other subcommands return
`CTAP2_ERR_INVALID_SUBCOMMAND`.

- **Key agreement:** one P-256 key per signer process, that is per `fptad` connection. libfido2 reuses the shared secret of
  a token request for `hmac-secret` in the same operation, so the key is not replaced
  after each token.
- **Token:** issued after a fingerprint match, for the permissions `mc`, `ga`, `cm` and
  `lbw` only (`CTAP2_ERR_UNAUTHORIZED_PERMISSION` otherwise). `mc` and `ga` require an RP ID
  and bind the token to it. A token expires 30 seconds after it was issued, is cleared
  after one `makeCredential` or `getAssertion`, and is replaced by the next request.
  It records the touch of the fingerprint match; a second use of that touch needs a
  new fingerprint check.
- **pinUvAuthParam:** verified with the token as HMAC key (16 bytes for protocol one,
  32 for protocol two), then the permission and the RP binding are checked. Every
  failure returns `CTAP2_ERR_PIN_AUTH_INVALID`. A zero-length parameter asks for a
  touch and returns `CTAP2_ERR_PIN_NOT_SET`.
- **uvRetries:** the three attempts allowed per request. Built-in UV is never blocked,
  because without a PIN there would be no way to unblock it.
- **hmac-secret:** `CredRandom` is `HMAC-SHA-256(secret, "fpta hmac-secret v1" ‖ 0x00 ‖
  uv ‖ credential ID)`, so it works for credentials that are not discoverable and needs
  no storage. Output is returned only after a touch and only for credentials created
  with the extension. Every touch is a fingerprint check, so the UV variant is used.
- **Credential management:** needs a token with `cm`. A token bound to an RP ID may only
  list and change that relying party's passkeys. `updateUserInformation` keeps the user
  ID and replaces the names. The `Next` subcommands continue a listing only on the
  CTAPHID channel that started it, within 30 seconds of the previous reply, and any
  other command ends it. Each passkey is listed with its `credProtect` level and, if
  it has one, its `largeBlobKey`.
- **credProtect:** the level is kept in the credential ID flags and echoed in the
  `makeCredential` extension output only when requested. Level 2 credentials are
  used without user verification only when the request lists them; level 3 only
  with verification. Discoverable credentials are filtered the same way.
- **largeBlobs:** one serialized array per user, at most 4,096 bytes
  (`maxSerializedLargeBlobArray`), initially the empty array. Writes need a token
  with `lbw`; each fragment is authenticated with `0xff × 32 ‖ 0x0c 0x00 ‖ offset ‖
  SHA-256(fragment)`, must follow the previous one, and the whole array must end
  with the first 16 bytes of its SHA-256. The array replaces the old one atomically.
- **largeBlobKey:** `HMAC-SHA-256(secret, "fpta largeBlobKey v1" ‖ 0x00 ‖ credential
  ID)`, for discoverable credentials created with the extension. `getAssertion`
  returns it only after a touch, which is stricter than CTAP 2.1 requires.

## U2F

`CTAPHID_MSG` carries ISO 7816-4 APDUs, short or extended length.

- **REGISTER** verifies the fingerprint, creates a TPM key and returns a key handle
  of at most 255 bytes (see below) and a self-signed X.509 certificate for that key.
  Each registration has its own certificate, so registrations cannot be linked.
- **AUTHENTICATE** with control byte `0x03` verifies the fingerprint and sets the
  presence flag, `0x08` signs without it, `0x07` only checks the handle (`0x6985` if
  it is valid, `0x6a80` otherwise).
- A timeout or a cancelled request returns `0x6985`, so the client asks again as it
  would for an untouched key. A refusal returns `0x6986`, which ends the client's
  retry loop instead of reopening the window.
- The window names the site as `U2F app` and the first four bytes of the application
  parameter: U2F sends only a hash.
- U2F handles are accepted by CTAP2 `getAssertion` for the same application
  parameter, which is how browsers use them through the `appid` extension.

## Confirmation window

`fpta-prompt` owns `net.fpta.Prompt` on the session bus and is started on demand
(`fpta-prompt.service`); it exits after a minute without requests.

| Method / signal | Meaning |
| --- | --- |
| `Begin(s site, u operation) → u id` | Show the window for a request |
| `SetState(u id, u state, i attempts_left)` | 0 waiting, 1 not recognized, 2 touch again, 3 recognized, 4 refused |
| `End(u id)` | Close the window |
| `Cancelled(u id)` | The user pressed Cancel or Escape |

The signer asks `fptad` to show the window. `fptad` accepts `Cancelled` only from the
connection that answered `Begin`, and passes it to the signer as a refusal. The window cannot approve anything: a match reported by
`fprintd` is still required. If the window is unavailable, a desktop notification
is used instead. Site names are rendered as plain text.

## Keys and credential IDs

- **Primary key:** ECC P-256 storage key in the owner hierarchy, created from a fixed
  template and cached for the lifetime of the signer process.
- **Credential keys:** ECDSA P-256 children with `fixedTPM` and `fixedParent`; the
  private part is only ever held in TPM-wrapped form.
- **Credential ID:**

  ```text
  0x02 | nonce (16) | flags (1) | length (2) | TPM2B_PUBLIC ‖ TPM2B_PRIVATE | HMAC-SHA256 (32)
  ```

  Flags: `0x01` created with `hmac-secret`, bits `0x06` the `credProtect` level (0
  means 1), `0x08` created with `largeBlobKey`. Version `0x01` IDs, from releases up
  to 0.2.0, have no flags byte and are still accepted.
- **U2F key handle** (version 3):

  ```text
  0x03 | flags (1) | x (32) | y (32) | TPM2B_PRIVATE | HMAC-SHA256 (32)
  ```

  The public area is rebuilt from the fixed key template and the point. The key is
  accepted only if the rebuilt area is byte-for-byte the one the TPM returned, and a
  key whose coordinates do not pack is drawn again. A handle is shorter than 255
  bytes, the U2F limit.

  The HMAC key is the store secret; the MAC covers the RP ID hash and all preceding
  bytes. IDs that are foreign, modified or belong to another relying party are
  rejected without using the TPM, which keeps large allow and exclude lists cheap.
- **Attestation:** `packed` self-attestation; U2F uses the certificate above.

## State

| File | Content |
| --- | --- |
| `secret` | 32-byte HMAC key for credential IDs, records and `hmac-secret` |
| `counter` | Global signature counter |
| `rk/<sha256(rp ‖ user)>` | Discoverable credential, authenticated with HMAC |
| `largeblobs` | Serialized large-blob array |
| `lock` | Exclusive lock: one signer per directory |

Every write goes to a temporary file followed by `fsync`, `rename` and a directory
`fsync`. Incomplete or inconsistent state is never reinitialised automatically.

## Performance

The primary key is created once per signer process. Allow and exclude lists are filtered by
HMAC alone. `fptad` and the signer sleep in `poll` while idle. After hibernation or a TPM reset,
lost handles are recovered with one reconnect.

## Sandboxing

| Unit | Main restrictions | `systemd-analyze security` |
| --- | --- | --- |
| `fpta-broker.service` | no capabilities, only `/dev/uhid`, no home, no network, syscall filter | 1.2 |
| `fptad.service` | read-only system and home, no network, syscall filter, non-dumpable | 1.1 |
| `fpta-signer@.service` | user `fpta`, only `/dev/tpmrm0`, no home, no network, private `/proc`, syscall filter | 0.7 |
| `fpta-prompt.service` | read-only system and home except `~/.cache`, Unix sockets only | – |
