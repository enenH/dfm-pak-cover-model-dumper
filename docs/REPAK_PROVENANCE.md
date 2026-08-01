# repak provenance

`vendor/repak` is a source vendoring of `repak` v0.2.3 plus the DFM compatibility and supply-chain hardening described below. It is intended to build from this repository without referring to the original local checkout.

## Upstream source

- Upstream repository: `https://github.com/trumank/repak.git`
- Upstream tag: `v0.2.3`
- Source commit: `e215472c51db69328b1ce77be2db24d24c1d646b`
- Imported tracked paths: all 81 paths returned by `git ls-files` in the source checkout
- Excluded state: `.git`, `target`, and all other untracked build or editor output
- License: `MIT OR Apache-2.0`; the upstream `LICENSE-MIT` and `LICENSE-APACHE` files are retained verbatim
- Dependency lock: the upstream `Cargo.lock` is retained

The upstream synthetic pack fixtures and their synthetic crypto configuration are included because they are tracked test inputs. They are not game archives or production/game credentials. No credential value is recorded in this document.

## Imported DFM working-tree patch

At import time the source checkout was at the commit above and had exactly five modified tracked files, with no other status entries:

- `repak/src/data.rs` — initializes the per-entry XOR mask.
- `repak/src/entry.rs` — carries the mask, bypasses parsing of DFM-scrambled serialized entry headers, and decodes masked encrypted payloads.
- `repak/src/ext.rs` — bounds serialized string allocations and rejects invalid lengths.
- `repak/src/footer.rs` — supports the DFM V11 footer variant that omits the encryption GUID and encrypted-index flag.
- `repak/src/pak.rs` — adds guarded DFM V11 footer/index layout fallbacks, range checks, and hash-verified single-byte index unobfuscation.

The SHA-256 below covers the source checkout's complete tracked diff from `HEAD`, before the repository-local hardening in the next section:

- Diff serialization: `git diff HEAD --binary --full-index --no-ext-diff --no-color`
- Serialized size: 15,796 bytes
- SHA-256: `b14cc0f0b7ccfaa5eb20b08eed2d43b1f39c51686143e1492bbfe65ad52f6981`

One way to reproduce it in PowerShell from an unchanged copy of that source checkout is:

```powershell
git diff HEAD --binary --full-index --no-ext-diff --no-color --output=repak-local.patch
(Get-FileHash -Algorithm SHA256 -LiteralPath .\repak-local.patch).Hash.ToLowerInvariant()
```

## Repository-local hardening after import

- `repak/src/entry.rs` consumes and discards the deterministic scrambled-header byte range instead of seeking over it. The bytes remain uninterpreted, truncated headers fail explicitly, and the upstream full-read invariant remains testable.
- `repak_cli/src/main.rs` adds `--aes-key-stdin`. It reads exactly one 64-hex-character line from standard input, never prints the input, and conflicts with the compatible existing `-a/--aes-key` option.
- `repak_cli/tests/cli.rs` covers an encrypted-index fixture, non-echo behavior, invalid input, and the argument conflict without embedding the fixture key in the test source.
- `README.md` documents the new CLI option.
- `oodle_loader/src/lib.rs` verifies the pinned SHA-256 for both existing and newly downloaded Oodle companion files. A failed download hash is rejected before any file is written; an existing mismatched companion is rejected rather than treated as a user-substitutable version.
- `repak_cli/tests/docs.rs` normalizes only the Windows `.exe` suffix in the help snapshot test so the same documentation assertion is portable.
- The two plain-text pack baselines are normalized to LF, matching the outer repository's `.gitattributes` policy and their canonical upstream Git blobs. Binary fixtures are unchanged.
- Upstream whitespace-only lines in the WiX template and one surplus final
  blank line in `LICENSE-MIT` are normalized so the outer repository's
  `git diff --check` remains clean; license text and installer semantics are
  unchanged.

The stdin option prevents a caller that pipes the key from placing it in the process argument vector. It does not disable terminal-driver echo for a human typing directly into an interactive console; callers should use a pipe or otherwise non-echoing input source.

## Verification

Verified on 2026-08-01 with Rust/Cargo 1.88.0:

```text
cargo +1.88.0 test --workspace --no-default-features
95 passed; 0 failed

cargo +1.88.0 build --workspace --no-default-features
passed
```

The 95 tests comprise 3 Oodle loader tests, 2 `repak` unit tests, 79 pack/parser tests, 10 CLI tests, and 1 CLI documentation test. Formatting was also checked with the installed stable `rustfmt`; the locally installed 1.88.0 toolchain did not include the `rustfmt` component.

The outer repository broadly ignores `.pak`, `.bin`, and crypto configuration names to keep real game data and credentials out of Git. The files with those names under `vendor/repak/repak/tests` are the upstream synthetic fixtures listed by the source `git ls-files`; integration must explicitly retain/force-add those exact vendored paths without weakening the ignore policy for real inputs elsewhere.
