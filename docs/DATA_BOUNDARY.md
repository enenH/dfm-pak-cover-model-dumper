# Data boundary

## Purpose

This checkout contains all project tool source needed to turn authorized Delta
Force Mobile PAK data into a local static collision model for cover and
occlusion decisions. It is a source repository, not an asset or credential
repository.

DFCOL output is collision data for programmatic queries. It is not a visual map
and intentionally excludes textures, materials, render meshes and other
render-only content.

## Allowed data flow

```text
explicit local PAK root         optional local MapsCooked roots
          |                     (Forrest / SecretService)
          v                                  |
 bundled indexer and extractor               |
          |                                  |
          +--------------+-------------------+
                         v
                bundled DFCOL generator
                         |
                         v
             ignored local collision output

local keyring -- GUID lookup -- stdin --> patched repak
```

No game asset, key or derived model crosses a network boundary by default. A
toolchain dependency or pinned Oodle companion may be fetched independently of
the input data; no PAK contents, key material or generated geometry may be sent
with that request. The bundled Oodle loader verifies the pinned hash for an
existing or newly fetched companion before loading it.

| Data class | May be read locally | May be committed |
| --- | --- | --- |
| Project tool source, documentation and schemas | Yes | Yes |
| Independently created synthetic fixtures | Yes | Yes, after review |
| User-authorized PAK/UCAS/UTOC inputs | Yes | No |
| `config/keyring.local.json` and real keys | At runtime only | Never |
| Unpacked or cooked commercial assets | Temporarily, when required | No |
| Separate Forrest/fallback or SecretService `MapsCooked` input | Yes | No |
| DFCOL, collision meshes and model binaries | Yes, as local output | No |
| Process memory or `/proc/<pid>/*` data | No | No |

## Input boundary

The caller explicitly selects the PAK root, work directory and output
directory. The project does not crawl drives, game installations, connected
devices, cloud storage or unrelated user directories to discover data or
credentials. It does not obtain assets from a third party or assist with
unauthorized distribution or access-control circumvention.

The complete source toolchain is selected from the checkout by default:

- patched `repak` source: `vendor/repak`;
- PAK indexer, extractor and generator: `tools`;
- orchestration and verification: `src/dfm_cover_dump`.

Only runtime data stays outside that boundary: current PAKs, the optional local
keyring, ignored work/output trees, and optional authoritative Forrest or
SecretService mobile `MapsCooked` roots. The Forrest root also provides the
bounded shared collision-body fallback for non-SecretService map profiles.
Explicit development overrides for a tool path do not change the rule that a
normal clone uses bundled tools.

PAK format details, GUIDs and keys are current-build facts. Reconstruct and
validate them on the authorized workstation for every game update. Historical
values are hints at most. Ambiguous layout, an unknown GUID, a missing key or a
mismatch must stop without publishing extracted output.

## Key boundary

The repository tracks only `config/keyring.example.json`, whose placeholders
are intentionally invalid. A user may copy it to the ignored
`config/keyring.local.json`. A local plan may contain that file's path so the
bundled adapters can open it, but it must never contain a key value.

After GUID lookup, the indexer or extractor sends the matching AES key value to
patched `repak` through standard input with `--aes-key-stdin`. The value must
not appear in:

- a command-line argument or environment variable;
- plan JSON, an inventory, manifest or generated model;
- stdout, stderr, status output, exception text or crash report;
- source, documentation, examples, fixtures or caches.

Do not use legacy `repak -a KEY`. Redaction is a defensive backstop, not
authorization to expose a value and redact it later.

## Processing boundary

Processing is local and file-based. The implementation must not read
`/proc/<pid>/*`, attach to a live process, inspect process memory or use live
runtime state to recover a key. It parses only explicitly selected containers
and retains only map packages and collision dependencies needed for the chosen
DFCOL output.

Indexes are key-free. Extraction and DFCOL generation each prepare a complete
staging tree before publishing. Existing `MapsCooked` and model output trees
are rejected unless the user explicitly planned replacement with `--overwrite`;
that one plan option authorizes the backup/publish contract for both stages.
A failed replacement rolls back instead of intentionally publishing a
file-by-file mixture.

Logs contain bounded status and non-secret error context only. They must not
contain keys, raw archive blocks, proprietary payloads or complete commercial
asset inventories.

## Output and repository boundary

PAKs, real keyrings, unpacked data, inventories, DFCOL files and model binaries
are local-only artifacts. `.gitignore` covers common paths and extensions, but
a renamed or already tracked file can bypass it. Before committing, run:

```powershell
git status --short
git diff --cached --stat
git ls-files
```

Inspect the results for restricted data. Use `git check-ignore -v <path>` to
confirm that a local artifact is ignored. Never force-add a local asset or
keyring. Tests that require geometry must construct small synthetic fixtures
whose origin and expected contents are reviewable.

Sharing source code or aggregate, non-proprietary measurements does not make
the underlying commercial assets publishable. If authorization is unclear,
keep the data outside the repository and do not distribute it.
