# Changelog

## 0.3.0 - 2026-12-21

- The CTAP2 engine, the TPM access, the state and the fingerprint check moved into
  `fpta-signer`, which runs as the system user `fpta`, one process per connection.
  `fptad` only relays and shows the window, and links no TPM, crypto or CBOR library.
  Your session no longer needs the `tss` group. State moves to `/var/lib/fpta/<uid>`;
  `fpta-migrate` moves existing passkeys (see the README).
- `credProtect` extension, levels 1 to 3.
- `largeBlobKey` extension and `authenticatorLargeBlobs`, up to 4,096 bytes.
- U2F (CTAP1) over `CTAPHID_MSG`, with key handles under 255 bytes and a self-signed
  certificate per registration. `getInfo` lists `U2F_V2`.
- `fpta-hw-check` covers U2F; `fpta-security-check` checks the signer's isolation and
  sends it malformed records.
- Cancelling in the window while the reader was still starting released it without
  `VerifyStop`; the verification is now stopped first.
- Signer protocol and `fpta-migrate` tests; fuzzing covers U2F; mutation test with
  45 mutants.
- CTAP 2.1: `FIDO_2_1` in `getInfo`, PIN/UV auth protocols one and two,
  `pinUvAuthToken` from the fingerprint (`clientPIN` without a PIN),
  `authenticatorSelection`.
- `hmac-secret` extension.
- Credential management: list, rename and delete passkeys with a token that has the
  `cm` permission.
- Credential IDs version 2 carry a flags byte; version 1 IDs keep working.
- `fpta-sleep-check`: sign-in after suspend, suspend during a request and a busy
  reader, on real hardware.
- CBOR helpers and credential ID wrapping moved out of `ctap2.c` into their own
  modules. No change in behaviour.

## 0.2.0 - 2026-11-27

- Confirmation window `fpta-prompt` (Qt 6): names the site, shows the sensor's
  progress and attempts left, and cancels the request. A desktop notification
  remains the fallback.
- The CTAPHID device version follows the release version.

## 0.1.0 - 2026-11-25

- CTAPHID and CTAP 2.0 authenticator with TPM 2.0 ES256 keys
- Fingerprint verification through fprintd with a desktop notification
- Privileged broker that exposes only a FIDO HID device
- Discoverable credentials (passkeys)
- Unit, end-to-end (libfido2 + swtpm), fprintd client and fuzz tests
- Virtual HID device on the virtual bus, claiming no USB vendor/product ID
