# Clause extensions

This repository hosts the official extension catalog and release downloads for Clause.

**Status** — The signed catalog is online. Run `clause ext search` to list available extensions.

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

## Publishing a release

The optional workflow input `signed_targets` accepts the next signed targets JSON.
It must preserve the existing catalog and add one stable release, with one package:

| Package | Path |
| --- | --- |
| For x86-64 Linux | `ID-vVERSION/ID-VERSION-x86_64-unknown-linux-gnu.tar.gz` |
| For any architecture, for an extension written in a scripting language | `ID-vVERSION/ID-VERSION-any.tar.gz` |

A version is published as one or the other, not both. A package for any architecture needs Clause 0.4
or newer and the interpreter it names. The workflow verifies the signature and the
draft asset before publishing the immutable release. It downloads the public
asset anonymously and checks it again before updating the catalog. A failed
download leaves the existing catalog in place. Dispatch the same signed input
again to retry after the release is public.

## Distribution tests

Packages are built and signed locally. GitHub-hosted runners test the
distribution scripts on pull requests, on changes to scripts and workflows
on main, and before each publication. The tests use temporary keys and
simulated release downloads. Run them locally in the verification environment
with `python -m unittest discover -s scripts -v`.
