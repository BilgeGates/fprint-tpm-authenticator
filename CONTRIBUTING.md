# Contributing

Small, focused pull requests are easiest to review. Before opening one, build and run
the tests (see README); CI repeats them on Arch, also with sanitizers, and
on Ubuntu.

Some changes need more:

- parsing: a fuzz run, see [docs/TESTING.md](docs/TESTING.md);
- broker, signer, services or transport: `fpta-hw-check` and `fpta-security-check` on
  real hardware. If you cannot run them, say so in the pull request.

Rules:

- C17, warnings are errors.
- Keep the broker and `fptad` minimal. Protocol, key and state handling belong in
  `fpta-signer`.
- Never add a runtime way to skip fingerprint verification, including for tests.
- Say what you tested on real hardware and what you did not.

Hardware reports are welcome: distribution, reader USB ID, browser and version,
and the output of `fpta-hw-check`. Remove your user and host names. Never attach
files from `/var/lib/fpta` or `~/.local/share/fpta`, fingerprint data or credential
IDs.

Report vulnerabilities privately, see [SECURITY.md](SECURITY.md).
