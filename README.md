# Clause extensions

This repository hosts the official extension catalog and release downloads for Clause.

**Status** — The signed catalog is online. The first extension is still in testing.

## How distribution works

- [GitHub Pages](https://kmas.github.io/clause-extensions/) serves signed catalog metadata under `metadata/`.
- [Releases](https://github.com/kmas/clause-extensions/releases) hosts the extension archives.
- Clause verifies the catalog using The Update Framework (TUF) and checks the size and SHA-256 digest of each download before installation.

Use Clause to install extensions and review the access they request before approving them.

## Metadata renewal

The Clause catalog workflow verifies and deploys main to GitHub Pages.
It refreshes the snapshot and timestamp daily at 04:37 UTC and on manual
dispatch. Only those two roles are signed in Actions. Changes to the root or
catalog require separate signatures. Root rotation also requires updating
the pinned root and verification code.

To check the current signatures locally, install the pinned dependencies
in a virtual environment and run the verifier.

```sh
python3 -m venv /tmp/clause-verify
/tmp/clause-verify/bin/pip install --only-binary=:all: --require-hashes -r scripts/requirements.txt
/tmp/clause-verify/bin/python scripts/refresh.py --verify
```
