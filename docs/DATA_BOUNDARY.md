# Data boundary

## Purpose

This project extracts only the map geometry needed to build a local model for
cover/occlusion decisions from Delta Force PAK data. It is a tool repository,
not an asset repository. Use is limited to local files that the user has
lawfully obtained and is authorized to inspect.

## Allowed data flow

```text
explicit local PAK paths + authorized local parser configuration
                              |
                              v
               offline validation and parsing
                              |
                              v
            minimum map/collision geometry
                              |
                              v
            local model in an ignored path
```

No asset, key, or derived model crosses a network boundary by default. Keys do
not enter this project's command-line arguments, JSON output, or plan files.

| Data class | May be read locally | May be committed |
| --- | --- | --- |
| Tool source, documentation, schemas | Yes | Yes |
| Independently created synthetic fixtures | Yes | Yes, after review |
| User-authorized PAK/UCAS/UTOC inputs | Yes | No |
| Keys and other credentials | At runtime only | Never |
| Unpacked/cooked commercial assets | Temporarily, when required | No |
| DFCOL, collision meshes, and model binaries | Yes, as local output | No |
| Process memory or `/proc/<pid>/*` data | No | No |

## Input boundary

The caller must choose each input path explicitly. The project must not crawl
drives, game installations, connected devices, cloud storage, or unrelated
user directories to discover assets or keys. It must not obtain assets from a
third party or assist with unauthorized distribution or access-control
circumvention.

When an authorized local parser requires a real key, configure it out of band
at the work site. This project's CLI and plan files must neither request nor
serialize it. Do not place a key in command examples, environment files
committed to Git, configuration defaults, source constants, test snapshots,
logs, crash reports, or manifests.

PAK version, footer/index layout, and key compatibility are specific to the
current game build. Reconstruct and validate those facts on site from the
current authorized local sample for every build. Historical versions, offsets,
keys, hashes, and filenames are hints at most and must never be treated as
current truth. On ambiguity or mismatch, stop without extracting data.

## Processing boundary

Processing is offline and file-based. The implementation must not read
`/proc/<pid>/*`, attach to a live process, inspect process memory, or use live
runtime state to recover a key. It should parse only the explicitly selected
containers and retain only the map/collision fields needed for cover judgment.

Temporary extraction and caches must use ignored, user-selected locations.
Logs should record status and non-sensitive error context only; they must not
contain keys, raw archive blocks, proprietary payloads, or complete asset
inventories.

## Output and repository boundary

PAKs, keys, unpacked data, DFCOL files, and model binaries are local-only
artifacts. `.gitignore` blocks common extensions and output directories, but a
renamed file or previously tracked file can bypass it. Before committing, run:

```powershell
git status --short
git diff --cached --stat
git ls-files
```

Inspect the results for restricted data. `git check-ignore -v <path>` can be
used to confirm that a local artifact is ignored. Do not force-add an ignored
asset. Tests that need geometry must construct small synthetic fixtures whose
origin and expected contents are reviewable.

Sharing source code or aggregate, non-proprietary measurements does not make
the underlying commercial assets publishable. When the authorization status
of an input or output is unclear, keep it outside the repository and do not
distribute it.
