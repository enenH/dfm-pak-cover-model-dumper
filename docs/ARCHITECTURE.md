# Architecture

This project is delivered as one auditable source checkout. The checkout owns
the complete project toolchain; game data and current-build key material remain
explicit local runtime inputs.

## Checkout boundary

```text
dfm-pak-cover-model-dumper/
  vendor/repak/                   patched Rust source
  tools/build_pak_index.py        PAK footer/index adapter
  tools/extract_map_assets.py     map-package extractor
  tools/generate_mobile_dfcols.py mobile collision generator
  src/dfm_cover_dump/             orchestration and DFCOL verifier
  bootstrap.ps1                   local repak build
  dfm-cover-dump.ps1              checkout-aware CLI launcher
```

`bootstrap.ps1` compiles `vendor/repak` into its ignored `target` directory.
The Python launcher resolves every default tool relative to the checkout, so a
normal plan does not require `--repak`, `--indexer`, `--extractor` or
`--generator`. Those overrides exist only for deliberate development and
validation. `doctor` reports whether the built repak and the three bundled
Python tools are present.

The checkout model is intentional: an installed Python package by itself is
not a substitute for the bundled Rust and Python source tree.

## Data flow

```text
explicit local PAK directory
            |
            v
      read-only scan
            |
            v
 bundled indexer ----> key-free pak_manifest.json + pak_contents.tsv
            |
            v
 bundled extractor --> local mobile MapsCooked tree
            |
            v
 bundled generator --> deterministic DFCOL files + aggregate manifest
            |
            v
 independent DFCOL header / bounds / CRC / manifest verification
```

The generated plan fingerprints each patched repak or bundled Python tool that
resolves to a readable file. An unresolved path remains visibly marked, has no
fingerprint and is not rejected by plan creation or dry-run; if it remains
unavailable, the real run fails when launching its stage. The executor verifies
available fingerprints before running an ordered `index`, `extract`, `build`
sequence and stops on the first failed stage. Plans store argument arrays and
ordinary local paths, but not AES key values. Every generated stage also
records the absolute plan-creation working directory, so relative runtime
paths keep the same meaning even when the plan is later run from elsewhere.

## Secret flow

`config/keyring.local.json` is a Git-ignored runtime input. Its path can be
recorded in a local plan, but its contents cannot. The indexer and extractor
look up a key by the PAK encryption GUID and send the selected value to patched
`repak` only through standard input with `--aes-key-stdin`:

```text
local keyring -- GUID lookup --> Python adapter -- stdin --> patched repak
```

The value must never enter repak's argv, the pipeline plan, manifests,
stdout/stderr, exception text or reports. Legacy `repak -a KEY` is outside the
supported contract. Missing, ambiguous and mismatched values fail closed.

## Source selection

The extractor publishes a staged `MapsCooked` tree only after all selected PAK
operations succeed. Normal map generation consumes that tree. Some complete
builds require authoritative mobile cooked data not present in the selected
base PAK set:

- `--forrest-input` selects the Forrest map source and the bounded shared-body
  collision fallback used by non-SecretService map profiles;
- `--secret-service-input` selects a separate SecretService `MapsCooked` root.

These are explicit local data inputs, not alternative tool implementations.
They remain outside Git and follow the same asset-handling boundary as the PAKs.

The generator also builds a complete staging tree before publishing its DFCOL
output and aggregate manifest. Extractor and generator both reject a non-empty
destination by default. A plan created with `--overwrite` authorizes the same
backup/publish replacement contract for both stages, with rollback on a failed
replacement instead of file-by-file mixing.

## Why DFCOL

DFCOL v1 stores static collision geometry needed for cover and occlusion
queries rather than a visually complete scene. Geometry sections contain
triangle meshes, height fields, boxes and convex meshes; actor records place
deduplicated geometry in the map. Materials, textures, render meshes and
render-only LODs are intentionally absent.

The verifier checks magic, version, file size, section bounds, header CRC,
payload CRC, hashes and aggregate-manifest metadata. It does not build the
consumer's BVH or prove linecast behavior, so final runtime validation remains
required.

## Fail-closed boundaries

- PAK layout, GUIDs and keys are build-specific and must be revalidated on the
  current authorized input.
- Unsupported or ambiguous PAK families stay visible in the index and are not
  silently treated as extractable.
- A change to a fingerprinted tool invalidates a reviewed plan; an unresolved
  tool has no drift protection and must become launchable before a real run.
- Existing non-empty extraction and DFCOL output trees are not replaced unless
  the plan was explicitly created with `--overwrite`; both stages publish a
  completed staging tree through the backup/replace contract.
- Generation requires mobile cooked collision sources. Visual meshes are not a
  substitute for PhysX collision geometry.
- Alternate/far proxy LODs and inactive event-state unions are excluded by map
  policy to avoid phantom cover.

## Non-goals

The project does not discover keys, bypass access controls, bundle game assets,
read live process memory, export a visually complete map, or claim universal
support for every PAK variant. It supplies source code and local processing;
the user supplies only authorized build-specific runtime data.
