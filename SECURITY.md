# Security and asset-handling policy

This repository contains the complete source of the project toolchain: the
patched `repak` source in `vendor/repak`, the Python indexer, extractor and
DFCOL generator in `tools`, and the orchestration/verification package in
`src`. It does not contain game data or current-build decryption material.

The tools are intended only for local game files that the user has lawfully
obtained and is authorized to inspect. The repository grants no permission to
acquire, redistribute, publish or otherwise use third-party assets or
credentials.

## Never commit sensitive or commercial data

Do not commit, attach to issues, or include in logs or test fixtures:

- real AES keys, keyrings, passwords, tokens, certificates or credentials;
- original PAK/UCAS/UTOC archives or their sidecars;
- unpacked or cooked game assets, including UAsset, UMap, UExp and UBulk data;
- generated DFCOL files, collision meshes, model binaries or memory dumps; or
- proprietary manifests and metadata when publication is not authorized.

`config/keyring.example.json` contains intentionally invalid placeholders.
Copy it to the Git-ignored `config/keyring.local.json` and fill the copy only
on the authorized workstation. A real keyring is runtime input, not project
source.

The `.gitignore` file is only a safety net and does not protect an already
tracked file. Review `git status` and the staged diff before every commit. Only
small, independently created synthetic fixtures may be tracked.

## Secret transport

PAK GUIDs and AES keys are specific to the current game build. Revalidate them
against the current authorized input and fail closed on an unknown GUID,
unsupported layout or key mismatch. Never hard-code or reuse an unverified
historical key.

The permitted transport is deliberately narrow:

1. the CLI gives the bundled indexer and extractor the local keyring **path**;
2. those tools select the value for the PAK GUID without printing it; and
3. the selected AES key value is written to patched `repak` through standard
   input using `--aes-key-stdin`.

The AES key value must never appear in a process argument, plan JSON, manifest,
stdout/stderr log, exception text, crash report, cache, source, documentation
or test snapshot. The keyring path may appear in a local plan; its contents
must not. Do not use legacy `repak -a KEY` or place a key in an environment
variable as a compatibility shortcut.

## Runtime boundaries

- Inputs are explicit local paths selected by the user. Do not crawl drives,
  installations, connected devices, cloud storage or unrelated accounts.
- Processing stays local by default. Do not upload assets, keys or derived
  geometry to a remote service.
- Do not read `/proc/<pid>/*`, attach to a live process, inspect process memory
  or recover credentials from runtime state.
- Extract only the map packages and collision dependencies needed for the
  requested DFCOL output, into an explicitly selected ignored work directory.
- A separately supplied Forrest or SecretService `MapsCooked` tree remains a
  local runtime input and follows the same no-commit rules.

Some PAK payloads require an Oodle companion library. The bundled loader pins
the expected artifact and checks its hash whether the file already exists or
is newly fetched. Treat that binary as a local runtime dependency, not as game
or project source; a mismatch must stop processing.

## Reporting a security issue

Report vulnerabilities privately to the repository maintainers. Do not open a
public issue containing a key, credential, commercial asset, sensitive local
path, or reproducible data extracted from a game archive. Use the smallest
synthetic reproduction possible and redact all secrets.

If restricted data is committed accidentally, stop publishing changes, notify
the maintainers privately, remove the data from the complete Git history, and
invalidate or rotate any credential you control. A later deletion commit does
not remove a pushed secret.

See [docs/DATA_BOUNDARY.md](docs/DATA_BOUNDARY.md) for the complete input,
processing and output boundary.
