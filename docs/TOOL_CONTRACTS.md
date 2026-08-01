# External tool contracts

The pipeline invokes three Python adapters plus a version-matched `repak`
executable. Paths are supplied explicitly when creating a plan.

## Index adapter

```text
python INDEXER --pak-root PAK_ROOT --output-dir WORK_DIR \
  --repak REPAK --jobs N
```

Expected outputs in `WORK_DIR` are an inventory manifest and an asset-path index
that the extract adapter can consume. Key material, if required, is owned by the
adapter and its local configuration. It must not be printed, returned in the
plan, or copied into this repository.

An adapter that forwards a key through a child process command line can expose
it to process-list inspection even when this project's report redacts it. A
production adapter should use a protected handle, inherited pipe, or an equally
bounded local mechanism supported by its parser. Treat legacy `repak -a KEY`
adapters as a local compatibility boundary, not as secret-safe transport.

## Extract adapter

```text
python EXTRACTOR --pak-root PAK_ROOT --work-dir WORK_DIR \
  --output WORK_DIR/MapsCooked --repak REPAK
```

The output is a UE mobile cooked package tree. An adapter should extract map
packages and all collision dependencies required by the generator, preserve
package sidecars, and handle Windows long paths.

Some `repak` builds load an Oodle companion library and may download it when it
is absent. For an offline/reproducible run, provision the authorized companion
ahead of time, verify its provenance and hash, and block runtime network access.
The plan fingerprints configured executable/script paths that resolve to
readable files; unresolved command names remain visibly marked in the plan.
Companion-library verification remains part of the selected adapter's contract.

## DFCOL generator

```text
python GENERATOR --input WORK_DIR/MapsCooked --output OUTPUT_DIR \
  [--map MAP ...] [--forrest-input PATH] [--secret-service-input PATH]
```

With `--audit`, the generator validates source selection without writing model
files. A normal build writes DFCOL files atomically and emits
`dfcol_mobile_manifest.json` with hashes, CRCs, section counts, and source
provenance.

The current known map identifiers are `AZ-5`, `Brakkesh`, `Dam_Iris`,
`SecretService`, `SpaceCenter`, `Tide`, and `Forrest`. Availability depends on
the supplied cooked inputs, not on this list alone.
