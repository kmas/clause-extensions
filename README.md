# Clause extensions

This repository hosts the official extension catalog and release downloads for Clause.

**Status** — The catalog is being prepared. No extensions are available here yet.

## How distribution works

- [GitHub Pages](https://kmas.github.io/clause-extensions/) serves signed catalog metadata under `metadata/`.
- [Releases](https://github.com/kmas/clause-extensions/releases) hosts the extension archives.
- Clause verifies the catalog using The Update Framework (TUF) and checks the size and SHA-256 digest of each download before installation.

When the catalog opens, use Clause to install extensions and review the access they request before approving them.
