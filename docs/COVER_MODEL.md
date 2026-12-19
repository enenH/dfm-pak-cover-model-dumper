# Cover-model semantics

The generated DFCOL scene is the static collision baseline used to answer
occlusion queries. It is not a complete snapshot of every object that can block
a shot at runtime.

## Coordinate contract

Geometry and actor transforms are stored in persistent-world/runtime PhysX
coordinates. The DFCOL loader does not swap axes or convert units. A runtime
consumer is responsible for applying the current world-origin offset to query
points when the game has rebased its world.

Dynamic doors, vehicles, deployables, and other moving actors do not belong in a
single static map file. Keep them in a separately refreshed overlay and query
the union of the immutable static scene and that overlay.

SpaceCenter has two alternative static scenes: `SpaceCenter.dfcol` is the
WithoutEvent baseline, and `SpaceCenter_WithEvent.dfcol` is the WithEvent
baseline. Select the file matching the current scene state; combining these
files would preserve boxes and structures at mutually exclusive positions.
The single `dfcol_mobile_manifest.json` describes both under
`maps.SpaceCenter.states`. The default filename is retained for compatibility,
not as evidence that WithoutEvent is correct for every match.

## Query result

A cover API should distinguish three outcomes:

```text
Clear    the valid segment has no collision
Blocked  the valid segment has a first hit
Invalid  bad coordinates, zero-length segment, no scene, or identity mismatch
```

Treating `Invalid` as `Clear` creates false visibility whenever loading, map
selection, or coordinate conversion fails. A useful first-hit result also
contains distance, point, normal, geometry id, and instance id. Batch linecasts
avoid repeated synchronization when checking several target points.

## Validation layers

1. `dfm-cover-dump verify` checks the file and manifest integrity accepted by
   this repository. It does not prove that a scene is complete.
2. The real consumer self-test must parse the model, build geometry/instance
   acceleration structures, and prove an automatic hit and miss.
3. Map-specific golden rays and bounds catch wrong map states, missing source
   groups, axis errors, and world-origin mistakes that a self-derived hit ray
   cannot detect.
4. For high confidence, compare bounded samples against the current runtime
   collision scene for the same build and state.

Every scene should carry build, map, and state identity. A mismatch must return
`Invalid` rather than silently reusing a model from another game build.
