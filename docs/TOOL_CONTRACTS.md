# Bundled tool contracts

The checkout contains the complete source for the patched `repak`, PAK
indexer, map extractor and DFCOL generator. A normal plan resolves all four
tools relative to the repository; callers do not need to pass external paths.

`bootstrap.ps1` builds `vendor/repak` into
`vendor/repak/target/release/repak.exe`. The following Python scripts run
directly from `tools`:

- `build_pak_index.py`;
- `extract_map_assets.py`;
- `generate_mobile_dfcols.py`.

The top-level CLI records and verifies hashes for tool paths that resolve to
readable files. An unresolved tool is explicitly marked, cannot be checked for
drift, and is not rejected by plan creation or dry-run; if it remains
unavailable, the real run fails when launching its stage. The optional
`--repak`, `--indexer`, `--extractor` and `--generator` overrides are
development interfaces, not runtime source dependencies.

Each generated stage records the absolute working directory in which the plan
was created. Relative runtime and development-override paths are therefore
anchored to plan creation instead of silently changing when `run` is invoked
from another directory.

## Key transport contract

The optional keyring path identifies `config/keyring.local.json` or another
explicit local file. A keyring **path** may appear in adapter argv and a local
plan; an AES key **value** may not.

For each encrypted PAK, the adapters select a key by encryption GUID and invoke
patched repak as follows:

```text
repak --aes-key-stdin list PAK
repak --aes-key-stdin unpack ... PAK
```

Exactly one 64-hex-character value is written to the child process's standard
input. It is never placed in argv, the plan, manifests, stdout/stderr or logs.
The legacy `repak -a KEY` form is forbidden by this pipeline. Missing and
invalid keys fail closed without echoing the supplied value.

## Bundled PAK indexer

The pipeline invokes the script equivalent of:

```text
python tools/build_pak_index.py \
  --pak-root PAK_ROOT --output-dir WORK_DIR \
  --repak BUNDLED_REPAK [--keyring LOCAL_KEYRING] --jobs N
```

It parses only PAKs below the explicit root and writes deterministic, key-free
outputs:

- `pak_manifest.json`: one metadata record per PAK;
- `pak_contents.tsv`: relative PAK path, chunk, GUID and asset path rows.

Unsupported or ambiguous formats and repak listing failures remain visible and
cause a nonzero result. The output never serializes a key value.

## Bundled map extractor

The pipeline invokes the script equivalent of:

```text
python tools/extract_map_assets.py \
  --pak-root PAK_ROOT --work-dir WORK_DIR \
  --output WORK_DIR/MapsCooked --repak BUNDLED_REPAK \
  [--keyring LOCAL_KEYRING] [--overwrite]
```

The extractor reads the key-free index, selects map-bearing PAKs, resolves each
relative path below `PAK_ROOT`, and preflights the required files and GUID/key
matches before unpacking. It restricts extraction to the configured map prefix
and preserves cooked package sidecars and collision dependencies.

Extraction occurs in a staging directory. A successful run atomically
publishes `MapsCooked` and writes the key-free
`map_unpack_manifest.json`. A failed run publishes no partial tree. A non-empty
destination is rejected unless `--overwrite` was explicitly planned.

Some Oodle-compressed entries require a companion binary. The bundled loader
uses a pinned location and expected hash, checks an existing file before use,
checks newly fetched bytes before writing, and fails closed on mismatch.

## Bundled DFCOL generator

The pipeline invokes the script equivalent of:

```text
python tools/generate_mobile_dfcols.py \
  --input WORK_DIR/MapsCooked --output OUTPUT_DIR \
  [--map MAP ...] \
  [--forrest-input FORREST_MAPS_COOKED] \
  [--secret-service-input SECRET_SERVICE_MAPS_COOKED] \
  [--audit] [--overwrite]
```

The normal input is the extractor's mobile cooked tree. `--forrest-input`
selects both the Forrest map source and a bounded shared collision-body
fallback for non-SecretService map profiles. `--secret-service-input` selects
the authoritative SecretService source only. Separate mobile `MapsCooked`
roots may be required when those dependencies are absent from the selected base
PAKs. These options select additional runtime data; they do not select external
generator code.

`--audit` parses and validates source selection without writing DFCOL. A normal
build writes all DFCOL files and `dfcol_mobile_manifest.json` into a complete
staging tree, then publishes the tree through backup/replace. The generator
rejects a non-empty destination by default. A plan created with `--overwrite`
passes that authorization to both extractor and generator; a failed replacement
rolls back rather than intentionally leaving a file-by-file mixture. The
aggregate manifest records hashes, CRCs, section counts and source provenance.

`SpaceCenter` always generates exactly two collision files:
`SpaceCenter.dfcol` for WithoutEvent and `SpaceCenter_WithEvent.dfcol` for
WithEvent. This applies both to `--map SpaceCenter` and to a default multi-map
build. Each file contains the common scene plus only its selected state layer.
`--audit` checks both closures; a missing or mismatched state rejects the build
before publication. The SpaceCenter profile is bound to the audited CN Mobile
`1.201.37119.49` content; other map profiles retain their existing bindings.

New builds write one manifest, `dfcol_mobile_manifest.json`, for the complete
output set. Each multi-state map declares its files in `maps[map].states`;
SpaceCenter uses the two filenames above and `default_state: "WithoutEvent"`.
Its top-level source read set is the union of both states, while each state
retains its own source provenance. The default file's counts/hash remain on the
map entry for existing consumers. Forrest states and their provenance are also
consolidated here; new builds no longer emit `Forrest.dfcol.manifest.json`.
The verifier still accepts that historical companion when checking old output.

Known map identifiers are `AZ-5`, `Brakkesh`, `Dam_Iris`, `SecretService`,
`SpaceCenter`, `Tide` and `Forrest`. Availability depends on the supplied
cooked inputs, not on the identifier list alone.

`SecretService` names the firing-range collision file. It is generated from the
`Maps/ShootingArea` V2 range (`ShootingArea/Runtime` proxies and
`PhysXShared_ShootingArea`, with `Maps/ShootingArea/ShootingArea.umap` as the
target marker), not from the SafeHouse lobby. `--secret-service-input` must
therefore point at a `MapsCooked` root that contains that range.

DFCOL is a static collision representation for cover/occlusion queries, not a
visual map. The independent verifier checks format and integrity; the real
consumer still needs a BVH/linecast self-test.
