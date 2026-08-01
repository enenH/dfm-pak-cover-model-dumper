# Architecture

This repository is a small, auditable orchestration layer around a version-matched
Delta Force PAK toolchain. It deliberately keeps game data, decryption material,
and large generated models outside Git.

## Data flow

```text
local PAK directory
        |
        v
  scan (read-only inventory)
        |
        v
  index adapter  ---> local manifest and asset index
        |
        v
  extract adapter ---> MapsCooked UE package tree
        |
        v
  DFCOL generator ---> one deterministic .dfcol per map
        |
        v
  independent DFCOL header/CRC/manifest verification
```

The `scan` command is native to this project and never opens a key file. The
`index`, `extract`, and `build` steps are explicit external-tool contracts. A
generated plan contains executable paths and ordinary file-system locations,
but never an AES key.

## Why DFCOL

DFCOL v1 stores the collision scene needed for cover queries instead of visual
materials, textures, or render-only LODs. Its geometry sections contain triangle
meshes, height fields, boxes, and convex meshes; actor records place that
deduplicated geometry in the map. A consumer can build acceleration structures
and answer line-of-sight or linecast queries without loading the original PAKs.

## Fail-closed boundaries

- PAK layout, filenames, and key material are build-specific. A plan must point
  at tools that were validated for the same game build as its input.
- Plans fingerprint every configured tool that resolves to a readable file and
  fail if it changes before execution. An unresolved command is marked as such
  for review. Native-library companions must be pinned by the adapter as well.
- Unsupported or ambiguous PAK families remain visible in the inventory and are
  not silently treated as extractable.
- Generation consumes mobile `MapsCooked` collision sources. Visual meshes are
  not a substitute for PhysX collision geometry.
- Alternate/far proxy LODs and inactive event-state unions must be excluded by
  the map policy to avoid phantom cover.
- DFCOL verification checks magic, version, file size, section bounds, header
  CRC, payload CRC, and aggregate-manifest metadata before an output is trusted.

## Non-goals

This project does not discover secrets, bypass access controls, bundle game
assets, export a visually complete Blender scene, or claim universal support
for every PAK variant. Those concerns stay in separately reviewed, locally
authorized adapters.
