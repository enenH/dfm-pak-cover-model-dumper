# Bundled generator provenance

`tools/generate_mobile_dfcols.py` is the repository-owned, standalone DFCOL
generator. It was copied in full on 2026-08-01 from
`dfm-plus-gongyi/user/tools/generate_mobile_dfcols.py` at source SHA-256
`97B141357B4D37424072A59D0BA50300231A6BA31D9CCCEBB5F1EF0EDB0815B5`.
The copied bytes matched that source before the first repository-local edit.
The intermediate file after only the portability edit had SHA-256
`EC3E82C81EA055405B68686F17D1F5C427D1C466493E3008E630B8FC50BA88A8`.
The current repository-hardened bundled file has SHA-256
`7CE7D8AECE85504B78AF4343678045480867A4B73F2315C0BB27B96AB92C24E9`.

Repository-local changes are intentionally limited to CLI portability and
output-publication safety:

- Machine-specific input and output defaults were replaced with paths relative
  to the caller's working directory: general, Forrest, and SecretService input
  use `work/MapsCooked`, while output uses `output`. On direct CLI use,
  `--forrest-input` and `--secret-service-input` follow an explicitly supplied
  `--input` unless separately overridden.
- A non-empty output directory is rejected unless `--overwrite` is explicit.
  Every generated file is written and fsynced in a unique sibling staging
  directory before the complete directory is renamed into place. During an
  overwrite the old directory is first renamed to a unique sibling backup;
  publication failure restores that backup, and successful publication removes
  it. File and symlink output targets are rejected. After resolving paths
  without requiring them to exist, the output must also be disjoint from every
  cooked input root in both directions; this prevents `--overwrite` from
  replacing an input tree or one of its ancestors. The resolved output is also
  forbidden from equalling or containing this source checkout or the active
  Python executable, so an overly broad `--output` cannot replace the toolchain
  used to run the generator.

The existing `--input`, `--forrest-input`, `--secret-service-input`, and
`--output` options remain available when a game revision needs separate cooked
roots. No parser, PhysX decoder, source-selection policy, expected count,
serializer, verifier, audit behavior, or map identifier was changed. The
hardening is implemented with the Python standard library.

## Version binding

The generator is a fail-closed profile for the CN Mobile cooked-package layouts
and map content known to its source revision. Its UE package assumptions,
PhysX 3.4 structures, package/object names, runtime groups, expected instance
counts, state selection, and `FarPhysicsProxy` exclusions are version-bound.
The seven exposed map identifiers are `AZ-5`, `Brakkesh`, `Dam_Iris`,
`SecretService`, `SpaceCenter`, `Tide`, and `Forrest`.

A game update is not validated merely because the script starts or emits a
file. Re-audit the extracted read set and expected closures, review selection
policy changes, regenerate deterministically, and validate the resulting DFCOL
with the consuming implementation before updating this bundled snapshot.

## Audit and data boundary

`--audit` parses the selected cooked-package closure and checks the encoded
selection/count invariants without writing DFCOL output. It does not establish
that archive decryption or extraction was complete, that inputs came from the
intended game build, or that the generated geometry matches in-game cover and
line-of-sight behavior. Those remain extraction-provenance and consumer/runtime
validation responsibilities.

This repository contains generator source only. It intentionally does not
contain game archives, cooked assets, extracted package bytes, generated map
models, encryption keys, key identifiers, or key-bearing command examples.
The hashes above identify source-code files; they are not asset, archive, key,
or generated-output hashes.
