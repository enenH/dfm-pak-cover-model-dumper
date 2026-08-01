# Security and asset-handling policy

This repository contains tooling only. It is intended to process local game
assets that the user has lawfully obtained and is authorized to inspect. It
does not grant permission to acquire, redistribute, publish, or otherwise use
third-party assets or credentials.

## Never commit sensitive or commercial data

Do not commit, attach to issues, or include in logs or test fixtures:

- AES keys, key files, passwords, tokens, certificates, or other credentials;
- original PAK/UCAS/UTOC archives or their sidecars;
- unpacked or cooked game assets, including UAsset, UMap, UExp, and UBulk data;
- generated DFCOL files, collision meshes, model binaries, or memory dumps; or
- proprietary filenames, manifests, or metadata when their publication is not
  authorized.

The `.gitignore` file provides a safety net for common names and extensions,
but it is not an authorization mechanism and does not protect files that are
already tracked. Review `git status` and the staged diff before every commit.
Only synthetic, independently created fixtures may be added to the repository.

## Runtime boundaries

- Inputs must be explicit local paths supplied by the user.
- Processing must remain local by default; do not upload assets, keys, or
  derived geometry to a remote service.
- The tooling must not read `/proc/<pid>/*`. PAK parsing must not depend on live
  process-memory inspection.
- The tooling must not search unrelated directories, connected devices, or
  user accounts for assets or credentials.
- Minimize extracted data to the geometry and metadata needed for cover-model
  generation, and write it only to an explicitly selected output directory.

PAK layout/version and decryption keys are build-specific runtime facts. For
every current game build, identify the PAK version again from the user's local
sample and have the authorized user provide or configure the matching key at
the work site through the authorized local parser, outside this repository's
CLI and plan files. Never reuse an unverified historical value, hard-code a
key, or store a real key in source, documentation, examples, fixtures, caches,
generated manifests, command lines, or plan files. A version or key mismatch
must fail closed.

## Reporting a security issue

Report vulnerabilities privately to the repository maintainers. Do not open a
public issue containing a key, credential, commercial asset, sensitive path,
or reproducible data extracted from a game archive. A safe report should
contain the smallest synthetic reproduction possible and redact all secrets.

If restricted data is committed accidentally, stop publishing further
changes, notify the maintainers privately, remove the data from the complete
Git history, and invalidate or rotate any credential that you control. Assume
that a pushed secret has been exposed; adding a later deletion commit is not
sufficient.

See [docs/DATA_BOUNDARY.md](docs/DATA_BOUNDARY.md) for the repository's full
input, processing, and output boundary.
