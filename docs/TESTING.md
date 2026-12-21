# Testing

## Running the tests

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

Requirements: `libfido2`, `swtpm`, `dbus` and `python`. No test touches real hardware
or the system bus.

With sanitizers:

```sh
cmake -S . -B build-asan -DFPTA_ENABLE_SANITIZERS=ON
cmake --build build-asan && ctest --test-dir build-asan
```

## Test suites

| Test | Scope |
| --- | --- |
| `ctaphid` | Maximum-size fragmentation, invalid sequence, channel and length, busy channel, timeout, cancellation during a request |
| `e2e_libfido2_swtpm` | The daemon with libfido2 as an independent client and `swtpm` as the TPM. libfido2 verifies every signature. Covers RP binding, modified IDs, exclude lists, silent assertions, passkeys, denial, cancellation, restart persistence, the counter and hostile CBOR |
| `ctap21_libfido2_swtpm` | CTAP 2.1 against the daemon and `swtpm`. Through libfido2: a token from the fingerprint, `hmac-secret` with one and two salts, and credential management (metadata, relying parties, passkeys with their public keys, rename, delete). As raw CTAPHID messages, with the client side written independently in the test: tokens for protocols one and two, single use, RP binding, permissions, expiry after 30 seconds, wrong MAC length or value, a point not on the curve, hmac-secret salt authentication and length, no output without a touch or for credentials made without the extension, credential-management errors, a listing continued from another channel or after 30 seconds |
| `ctap21_libfido2_swtpm`, continued | `credProtect`: libfido2 reads the level back from `makeCredential` and credential management; raw requests show level 2 and 3 credentials hidden from silent requests, invalid levels rejected, extension output only when asked and every reply in canonical CBOR. Large blobs: libfido2 writes, reads and removes a blob with the `largeBlobKey` of a passkey and gets the same key from `getAssertion` and credential management; raw requests cover every error of `authenticatorLargeBlobs` (missing or extra parameters, lengths, sequence, `lbw` permission, wrong MAC, digest), replacing the array and no key without a touch. U2F: libfido2 registers with U2F forced, verifies the attestation, signs in, honours an exclude list and then uses the U2F handle over CTAP2; raw APDUs cover short and extended encodings, wrong lengths, class and instruction, check-only, signing with and without presence, modified handles and application parameters, and a refusal |
| `signer_protocol` | `fpta-signer` driven over a socket pair as a hostile client: a state root readable by others and a second signer on the same state are refused; unknown and short records, cancel and window answers outside a request and an oversized record are ignored; a cancel ends only its own request; a refusal in the window denies the request; a clean disconnect exits with status 0 |
| `migrate_userns` | `fpta-migrate` as root of a user namespace with a second user: no source, a secret that is a symlink to a root-only file, a held lock, stray and symlinked files in `rk/`, owners and modes of the copy, and refusal to overwrite. Skipped (status 77) where `newuidmap` cannot run |
| `fprintd_client` | The real D-Bus client against a scripted `fprintd` and a scripted window on a private bus: match, retry, wrong finger, busy reader, browser cancellation, Cancel in the window and reader error, with and without the window; the reader is always released |
| `prompt_render` | Renders the window off-screen |

In the end-to-end tests the fingerprint step is scripted by `tests/fake_uv.c`, which is
linked only into the `fpta-signer-test` binary. That binary is never installed and the
signer has no option to skip verification. The tests run the real `fptad` between
libfido2 and the test signer.

With libfido2 older than 1.15, which sends only the preview credential management
command, the credential management part through libfido2 is left out; the raw requests
still cover it.

## Fuzzing

```sh
cmake -S . -B build-fuzz -DCMAKE_C_COMPILER=clang -DFPTA_ENABLE_FUZZING=ON -DBUILD_TESTING=OFF
cmake --build build-fuzz --target fuzz_ctap
./build-fuzz/fuzz_ctap -max_len=4096 -max_total_time=600
```

The target feeds CTAP2 requests, U2F APDUs and raw CTAPHID reports, with the TPM and
the verifier stubbed. Fuzzing found that libcbor allocates containers from their
declared size; a structural bounds check now runs before parsing, with a regression
test.

## Mutation testing

```sh
tools/mutation-test.py
```

The script disables one security check at a time in a copy of the tree (token
permission, RP binding, expiry and single use, MAC length, point validation,
hmac-secret salt authentication, length and touch, credential-management
authorization and channel binding, credential ID and U2F handle MAC, deletion,
credProtect levels, large-blob authentication, order, length and digest,
largeBlobKey touch and residency, U2F verification, check-only and refusal, and the
signer's record size, state root mode and cancel scope) and runs the end-to-end and
signer suites. Every mutant must make a suite fail; the script exits non-zero
otherwise.

## Static analysis

`gcc -fanalyzer` and the Clang static analyzer (core, unix, security and bounds
checkers) report no findings. Binaries are built as PIE with full RELRO, a
non-executable stack and the stack protector.

## On real hardware

```sh
fpta-hw-check         # registration, sign-in, U2F and wrong-finger rejection
fpta-security-check   # permissions, isolation, broker takeover, hostile input
fpta-sleep-check      # sign-in across suspend, during suspend and with a busy reader
```

They are installed from `tools/`. `fpta-security-check` sends 20,000 hostile HID reports to the live device and checks
that the daemon keeps working.

## Results for 0.3.0

| Check | Result |
| --- | --- |
| Automated tests, with and without sanitizers | Passed |
| Fuzzing, 19.5 million executions over CTAP2, U2F and CTAPHID | No findings |
| Mutation test | 45 / 45 caught |
| `gcc -fanalyzer`, Clang static analyzer | No findings |
| `systemd-analyze security --offline` | signer 0.7, `fptad` 1.1 |
| `migrate_userns` in a real user namespace | Passed |
| `fpta-hw-check` on hardware | 20 / 20 |
| `fpta-security-check` on hardware | 29 / 29 |
| `fpta-sleep-check` on hardware | 11 / 11 |

`fpta-hw-check` was repeated on the released version. The security and sleep checks
ran before the last fix (cancelling while the reader starts), which is covered by the
`fprintd_client` test.

## Results for 0.2.0

| Check | Result |
| --- | --- |
| Automated tests, with and without sanitizers | Passed |
| Fuzzing, about 12 million executions | No findings |
| `fpta-hw-check`, with the confirmation window | 13 / 13 |
| `fpta-security-check` | 17 / 17 |
| `fpta-sleep-check`: 3 suspends, suspend during a request, busy reader | 10 / 11: one sign-in with the enrolled finger was not accepted |
| Brave on webauthn.io: registration, sign-in, cancellation, wrong finger | Passed |

Hardware: HP ProBook 450 G8, ELAN `04f3:0c5e`, Intel TPM 2.0, Arch Linux.

Not yet tested: Firefox, Chromium, Google Chrome, Snap and Flatpak browsers, other
distributions, and a real lock screen holding the reader (simulated with `fprintd-verify`).
