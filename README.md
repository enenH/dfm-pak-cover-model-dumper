# DFM PAK cover-model dumper

Build deterministic collision-only map models for cover and occlusion queries
from a locally authorized Delta Force mobile PAK dump.

The repository keeps the workflow reviewable and reproducible:

1. inventory PAKs without opening their encrypted contents;
2. create a JSON plan containing explicit tools and paths, but no keys;
3. invoke version-matched index and extraction adapters to produce
   `MapsCooked`;
4. invoke the mobile collision generator to produce DFCOL v1 files; and
5. independently check DFCOL structure, section bounds, CRCs, hashes, and the
   aggregate manifest.

DFCOL is collision data, not a visual scene export. It intentionally omits
materials, textures, render meshes, and render-only LODs.

## Status

This initial repository provides the orchestration CLI, deterministic PAK
inventory, fail-fast external-tool pipeline, secret redaction, and DFCOL
integrity verification. The build-specific PAK parser and cooked-package/PhysX
generator remain external adapters because their layouts and selection profiles
change with the game build.

Known generator map identifiers are:

```text
AZ-5  Brakkesh  Dam_Iris  SecretService  SpaceCenter  Tide  Forrest
```

Support is determined by the selected adapter profile and current cooked input;
the presence of a name in this list is not proof that a PAK build is supported.

## Requirements

- Python 3.11 or newer;
- a `repak` build validated against the exact input PAK build;
- a local index adapter and extraction adapter matching that `repak`; and
- a mobile `MapsCooked` to DFCOL generator matching the current map profiles.

There are no Python runtime dependencies outside the standard library.

## Quick start

Run directly from the checkout:

```powershell
$env:PYTHONPATH = 'src'
python -m dfm_cover_dump --help
```

Create a read-only inventory. SHA-256 is opt-in because hashing large PAK dumps
can be expensive:

```powershell
python -m dfm_cover_dump scan E:\path\to\pak-root `
  --json E:\path\to\work\pak-inventory.json
```

Create a reviewable plan. All intermediate and output directories should be
outside the Git checkout:

```powershell
python -m dfm_cover_dump plan `
  --pak-root E:\path\to\pak-root `
  --work-dir E:\path\to\cover-work `
  --output-dir E:\path\to\cover-output `
  --repak E:\path\to\repak.exe `
  --indexer E:\path\to\build_pak_index.py `
  --extractor E:\path\to\extract_map_assets.py `
  --generator E:\path\to\generate_mobile_dfcols.py `
  --map AZ-5 `
  --json E:\path\to\cover-work\plan.json
```

Review the JSON, then validate stage selection without executing any adapter:

```powershell
python -m dfm_cover_dump run E:\path\to\cover-work\plan.json --dry-run
```

Execute the reviewed plan:

```powershell
python -m dfm_cover_dump run E:\path\to\cover-work\plan.json `
  --json E:\path\to\cover-work\run-report.json
```

Verify output integrity:

```powershell
python -m dfm_cover_dump verify E:\path\to\cover-output
```

Integrity verification does not build a BVH or perform a linecast. Final runtime
proof still requires the real consumer's DFCOL self-test against the generated
file.

## Pipeline contracts

The plan contains three ordered stages: `index`, `extract`, and `build`. Commands
are argument arrays rather than shell strings, and execution stops on the first
nonzero exit. A bounded rerun can use `--start-at` and `--stop-after`.

The generator must receive a directory whose basename is `MapsCooked`, with
mobile cooked package sidecars and the required collision dependencies. Its
`--audit` mode checks source selection and instance closure only; it does not
generate or fully validate DFCOL.

See [architecture](docs/ARCHITECTURE.md), [tool contracts](docs/TOOL_CONTRACTS.md),
[cover-model semantics](docs/COVER_MODEL.md), and
[data boundary](docs/DATA_BOUNDARY.md) for the exact split of responsibility.

## Development checks

```powershell
$env:PYTHONPATH = 'src'
python -m compileall -q src tests
python -m unittest discover -s tests -v
git diff --check
```

Only synthetic fixtures belong in tests. PAKs, keys, cooked assets, inventories,
and generated model files must not be committed; see [SECURITY.md](SECURITY.md).
