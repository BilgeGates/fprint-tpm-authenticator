# Security

## Reporting a vulnerability

Report vulnerabilities privately with **Report a vulnerability** on the repository's
Security tab. Please do not open a public issue. Only the latest release is supported.

## Security model

fpta protects against:

- copying keys off the machine: keys are created in the TPM and cannot be exported;
- phishing: each signature is bound to one relying party ID;
- remote websites: a user-verified signature requires a fingerprint match at the
  time of the request;
- unprivileged access to `/dev/uhid`: only the broker can create the device, and it
  creates only a FIDO device;
- your own programs reading the secrets or using the TPM keys: the state, the TPM
  access and the fingerprint check belong to the system user `fpta`; your session
  needs no `tss` membership and cannot read `/var/lib/fpta`;
- one user reaching another user's keys: the signer serves only the state of the
  user named by the socket's peer credentials, refuses root, and verifies that
  user's finger on that user's active seat;
- malformed requests: CBOR sizes, depth and duplicate keys are checked before
  parsing; signer records of the wrong type or size are ignored.

## Limitations

- **The TPM does not enforce the fingerprint check.** `fpta-signer` decides in
  software and the keys have empty authorization. Anyone who can run code as `fpta`,
  in the `tss` group or as root can sign without a fingerprint.
- **A program of yours can still ask for a signature**, as with a USB security key:
  it can send a request for any site to the virtual device or, while `fptad` is not
  connected, to the signer itself. The fingerprint check still runs, but the window
  names the site only for requests that come through `fptad`. Touch the sensor only when you started the operation.
- **Upgrading from 0.2.0 or earlier:** those releases kept the secret in your home
  directory, readable by your programs. If you suspect malware ran as your user,
  register your passkeys again after `fpta-migrate`.
- **Use full-disk encryption.** Someone who boots another system on the same laptop
  can read `/var/lib/fpta` and use the TPM.
- The signer, which parses CBOR and U2F messages, runs as `fpta` in a systemd
  sandbox. A flaw in it would expose every user's state on the machine; it is
  fuzzed and analysed, see [docs/TESTING.md](docs/TESTING.md).
- `fpta` may ask `fprintd` to verify any user, through the polkit rule
  `50-net.fpta.signer.rules`. The signer names only the user who connected.
- Root or a compromised kernel controls everything, including `fprintd` results.
- The sensor's false-accept rate and spoof resistance depend on the reader and
  `libfprint`, not on this project.
- Desktop notifications can be imitated by local programs. The browser dialog also
  names the site.
- Another program of the same user can connect to the broker or the signer before
  `fptad` and block the security key: each serves one connection of a user at a time.
- Attestation is "packed" self-attestation, and U2F registrations carry a certificate
  signed by the credential's own key, so sites that require certified authenticators
  reject them.
- U2F has no user verification flag: a U2F signature with the presence flag set
  still required a fingerprint match. A U2F request without presence is signed
  without one, as U2F allows.
- Requests with `up=false` are answered without a fingerprint, with the presence and
  verification flags cleared, as CTAP2 allows. With a valid `pinUvAuthToken` such a
  request carries the verification flag of the fingerprint match that issued the
  token, at most 30 seconds earlier.
- There is no PIN. If the reader fails, passkeys cannot be used until it works again.
- Built-in UV is never blocked after failed attempts; each request allows three.
- `hmac-secret` outputs and `largeBlobKey` values are derived from the store secret.
  Losing the state directory changes them, so data encrypted with them can no longer
  be decrypted.
- A TPM clear, a mainboard replacement or deleting the state directory destroys all
  credentials.

This project has not had an independent security audit.
