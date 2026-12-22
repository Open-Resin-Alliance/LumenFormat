# Metadata chunk

<!-- Part of the LUMEN Format Specification. Section numbers (`§3.1`) are stable anchors across the parts. -->

## 4.2 META - Metadata Chunk

**Type tag:** `META` (`0x4D 0x45 0x54 0x41`). Required. Exactly one per file.

**Flags:** zstd-compressed. Encrypted if `AUTH` present.

Human-readable print parameters as a single JSON object.

**Required fields:**

```jsonc
{
  "meta_version": 1,
  "normal_exposure_ms": 2500,
  "bottom_exposure_ms": 30000,
  "bottom_layer_count": 4,
  "transition_layer_count": 8,
  "layer_height_um": 50,
  "lift_slow_distance_um": 5000,
  "lift_slow_speed_um_min": 65000,
  "retract_fast_distance_um": 5000,
  "retract_fast_speed_um_min": 150000
}
```

**Optional fields:**

```jsonc
{
  // Two-stage motion: a lift runs slow then fast, a retract fast then slow.
  "lift_fast_distance_um": 3000,
  "lift_fast_speed_um_min": 180000,
  "retract_slow_distance_um": 3000,
  "retract_slow_speed_um_min": 180000,

  // Vat tilting (tilting-vat printers; 0 = no tilt). Tilt down is the peel
  // (vat away from the plate) and tilt up returns it to level. Bottom variants
  // inherit from normal if absent, and all participate in bottom/transition blending.
  "tilt_down_speed_deg_min": 300,
  "tilt_up_speed_deg_min": 600,
  "tilt_amount_pct": 100,
  "bottom_tilt_down_speed_deg_min": 150,
  "bottom_tilt_up_speed_deg_min": 300,
  "bottom_tilt_amount_pct": 100,

  // Bottom-layer overrides (inherit from normal if absent)
  "bottom_lift_slow_distance_um": 6000,
  "bottom_lift_slow_speed_um_min": 50000,
  "bottom_lift_fast_distance_um": 4000,
  "bottom_lift_fast_speed_um_min": 120000,
  "bottom_retract_fast_distance_um": 6000,
  "bottom_retract_fast_speed_um_min": 100000,
  "bottom_retract_slow_distance_um": 4000,
  "bottom_retract_slow_speed_um_min": 120000,

  // Wait/rest times (milliseconds)
  "wait_time_before_cure_ms": 1000,
  "wait_time_after_cure_ms": 0,
  "wait_time_after_lift_ms": 500,
  "bottom_wait_time_before_cure_ms": 1500,
  "bottom_wait_time_after_cure_ms": 0,
  "bottom_wait_time_after_lift_ms": 1000,

  // PWM (0–255, default 255)
  "light_pwm": 255,
  "bottom_light_pwm": 255,

  // Temperature control - target temperatures in Celsius (optional)
  // Omitted or null = printer default (unheated)
  "chamber_temperature_c": 30.0,
  "vat_temperature_c": 28.0,
  // Optional heat-soak holds before layer 0, in milliseconds; 0 = no extra hold
  "chamber_heat_soak_wait_ms": 300000,
  "vat_heat_soak_wait_ms": 120000,

  // Resin working curve - experimental, for future physics-based exposure
  // calculation by Odyssey firmware. If omitted, the printer falls back to
  // the traditional exposure-time model.
  "cure_curve": {
    "dp_um": 120,           // Penetration depth (μm) - how deep UV penetrates before dropping to 1/e
    "ec_mj_cm2": 7.5,         // Critical exposure (mJ/cm²) - energy at which resin begins to cure
    "e0_mj_cm2": 3.0          // Base energy (mJ/cm²) - energy absorbed before polymerization starts
  },

  // Anti-aliasing (informational)
  "anti_aliasing": {
    "enabled": true,
    "level": 8,
    "mode": "blur",
    "minimum_alpha_percent": 35.0
  },

  // Material library. One entry per distinct material used by this print.
  // `META.sectors[].material_index` indexes into this array; sector 0 defaults to index 0.
  "materials": [
    {
      "name": "Standard Grey",
      "brand": "DragonFruit",
      "family": "standard",
      "density_g_ml": 1.1,
      "color_rgba": [128, 128, 128, 255]
    }
  ],

  // Per-sector base timing and optional identity. One entry per sector >= 1;
  // sector 0 has no entry and resolves from META alone. Absent fields are
  // inherited from META field by field, and any timing field may appear here.
  "sectors": [
    {
      "sector_id": 1,                 // required, unique, >= 1
      "material_index": 1,            // optional, indexes META.materials
      "color_rgba": [0, 255, 0, 128],  // optional display hint; does not affect exposure
      "name": "Support",              // optional
      "normal_exposure_ms": 3000,     // and any other META timing field
      "bottom_layer_count": 5
    }
  ],

  // Printer identity and mechanism. `uses_tilting_vat` is optional and defaults
  // to false; true marks a printer whose peel mechanism tilts the vat.
  "printer": {
    "name": "Ares 12K",
    "manufacturer": "Open Resin Alliance",
    "firmware_version": "2.1.0",
    "serial": "",
    "uses_tilting_vat": true
  },

  // Format-wide opt-in for closed-loop sensor adaptation; false = execute verbatim
  "smart_kinematics": false,

  // Run vat tilt down with platform lift, and tilt up with retract, when true.
  // False or absent = the fixed sequential order in "Layer motion order".
  "simultaneous_tilt_lift": false,

  // Scale compensation (percent)
  "scale_compensation_pct": { "x": 0.0, "y": 0.0, "z": 0.0 },

  // Estimates (informational)
  "estimated_print_time_sec": 14400,
  "estimated_resin_volume_ml": 42.5,

  // Slicer attribution
  "slicer": {
    "name": "DragonFruit",
    "version": "1.0.0",
    "url": "https://openresin.org"
  },

  // Custom key-value metadata
  "extra": {}
}
```

**Motion model.** Lift and retract are each performed in two segments, and a
`*_distance*` field is the length of one segment, not a total:

| Segment | Distance | Speed |
|---------|----------|-------|
| Lift, slow - the peel, to break the layer away from the film | `lift_slow_distance_um` | `lift_slow_speed_um_min` |
| Lift, fast - the remainder of the lift | `lift_fast_distance_um` | `lift_fast_speed_um_min` |
| Retract, fast - most of the return | `retract_fast_distance_um` | `retract_fast_speed_um_min` |
| Retract, slow - the final approach | `retract_slow_distance_um` | `retract_slow_speed_um_min` |

A lift runs its slow segment first and its fast segment second; a retract runs its fast
segment first and its slow segment second. The name says which segment it is, so the order
of execution is never in doubt, and it is the same fact in both directions - which is why
the fields are named for the role rather than numbered, since the first segment of a lift
is the slow one and the first segment of a retract is the fast one.

The name does not constrain the speeds: an encoder may set either segment faster than the
other, and a validator must not require that the slow segment is the slower of the two. The
name describes the part the segment plays in the move, not a comparison.

The total travel of a move is the sum of its two segments. A segment whose distance or speed
is `0` is not performed, so a single-stage move is the degenerate case: a single-stage lift
sets `lift_fast_distance_um` to `0`, and a single-stage retract sets `retract_slow_distance_um`
to `0`. The `bottom_*` fields follow the same model.

**Vat tilting.** A tilting-vat printer separates the layer by tilting the resin vat relative
to the build plate, optionally alongside a platform lift. `META.printer.uses_tilting_vat`
is the optional boolean capability flag that identifies such a machine: `true` for a tilting
vat, `false` or absent otherwise. The flag is descriptive and does not itself request a
tilt; the tilt cycle is requested by the resolved tilt fields below. The optional tilt fields
describe two independently controlled directions as a second set of motion settings alongside
lift and retract:

| Segment | Speed | Travel |
|---------|-------|--------|
| Vat tilt down - separation, vat away from the plate | `tilt_down_speed_deg_min` | `tilt_amount_pct` |
| Vat tilt up - return to the calibrated level position | `tilt_up_speed_deg_min` | `tilt_amount_pct` |
| Bottom-layer variants | `bottom_tilt_down_speed_deg_min`, `bottom_tilt_up_speed_deg_min` | `bottom_tilt_amount_pct` |

- `tilt_down_speed_deg_min` and `tilt_up_speed_deg_min` are the angular speeds of the two
  tilt segments, in whole degrees per minute. They are independent: the down and up speeds
  may differ, because a given vat and resin can need a different speed for each direction.
- `tilt_amount_pct` is how far the vat tilts down, as a whole-number percent of the printer's
  own maximum tilt: `0` means no tilt and `100` means the full range. Tilt up traverses the
  same travel back to the calibrated level position. A binary tilting vat with no adjustable
  travel uses `100`; because an absent field resolves to `0`, a binary tilting-vat encoder
  MUST write `tilt_amount_pct: 100`. The printer maps the percentage onto its own mechanism.
  Values outside `0..=100` are invalid ([§11.2](17-validation.md#112-semantic-validation)).
- Each direction is one segment in v1.1; unlike lift and retract there is no slow/fast split
  inside a tilt direction. A future revision can add slow/fast tilt segments additively.
- A tilt cycle is performed when the resolved `tilt_amount_pct`, `tilt_down_speed_deg_min` and
  `tilt_up_speed_deg_min` are all non-zero: the vat tilts down by the resolved amount at the
  resolved down speed, and later tilts up to level at the resolved up speed. If any of the
  three is `0`, no tilt cycle is performed, just as a zero-distance or zero-speed lift segment
  is not performed.
- `bottom_tilt_*` fields follow the same model as the bottom lift and retract fields: they
  apply on bottom layers, an absent one equals its normal counterpart, and all six tilt
  fields interpolate between bottom and normal over the transition range
  ([§8](14-layer-timing.md#8-per-layer-settings-model)).
- If any tilt field in META, a `META.sectors` entry or an `LROV` payload is non-zero,
  `META.printer.uses_tilting_vat` MUST be `true` (`tilt.capability_flag`,
  [§11.2](17-validation.md#112-semantic-validation)). A file that requests tilt without
  declaring the printer capability is invalid rather than inferred from the fields.
- When a tilt cycle is performed, the file requests a tilting-vat peel. A printer whose
  hardware cannot tilt the vat MUST refuse such a file rather than print it with straight
  lift alone; a file that leaves the tilt fields absent or zero, or resolves any of them to
  zero, requests no tilt and is printable by any conforming reader. The lift and retract
  fields remain required, because they describe the Z-axis travel a tilting-vat printer may
  still use.
- A file that performs a tilt cycle on any layer MUST carry exactly one ORA-standard
  `TILT` marker extension (`EXTD` with `vendor_id = 0`, `ext_type = TILT`, `critical = 1`,
  `ext_version = 1`, empty `ext_data`) so a pre-v1.1 reader refuses the file instead of
  skipping the tilt fields and printing straight lift; a file that performs no tilt cycle
  MUST NOT carry it (`extd.tilt_marker`, `extd.tilt_presence`,
  [§11.2](17-validation.md#112-semantic-validation), [§4.12](10-scene-chunks.md#412-extd---extension-chunk)).
  The marker is a refusal guard and carries no parameters of its own.

**Layer motion order.** By default a layer or sector cycle runs in this fixed order; the
`simultaneous_tilt_lift` option below changes steps 3-4 and 6-7 to run concurrently:

1. `wait_time_before_cure_ms`, then expose the layer.
2. `wait_time_after_cure_ms`.
3. Vat tilt down, if a tilt cycle is requested.
4. Platform lift, slow segment then fast segment, if performed.
5. `wait_time_after_lift_ms` - the pause at maximum separation. It follows both the vat's
   tilt down and the platform's lift, and precedes both the platform's retract and the vat's
   tilt up. In a tilt-only cycle it is the pause between tilt down and tilt up; in a
   lift-only cycle it is the pause between lift and retract.
6. Platform retract, fast segment then slow segment, if performed.
7. Vat tilt up, if a tilt cycle was requested, returning the vat to its calibrated level
   position.

So a cycle that uses both mechanisms runs tilt down, platform up, platform down, tilt up,
with `wait_time_after_lift_ms` held at the point of maximum gap between the print and the
release layer. The `bottom_*` wait fields follow the same placement on bottom layers.

**Simultaneous tilt and platform motion.** `simultaneous_tilt_lift` is an optional top-level
META boolean, default `false`, and like `smart_kinematics` it is file-wide and not part of
`META.sectors`, `LROV` or `PROF.settings`. When it is `true` and a cycle performs both a
tilt cycle and platform motion, the separation moves start together - vat tilt down and
platform lift begin at the same instant - and the return moves start together after the
wait - platform retract and vat tilt up begin at the same instant. Each mechanism still
follows its own segment order and speeds; the two run concurrently. `wait_time_after_lift_ms`
still begins at maximum separation, once both separation moves have completed, and both
return moves must finish before the next layer's cycle begins. If only one mechanism is
performed, the motion is unchanged. A printer that cannot drive the two mechanisms
concurrently MUST refuse a file that requests this mode rather than serialize the motions.
When the field is `false` or absent, the fixed sequential order above applies.

**Thermal settings.** `chamber_temperature_c` and `vat_temperature_c` are optional target
temperatures in Celsius for the chamber and resin vat. `chamber_heat_soak_wait_ms` and
`vat_heat_soak_wait_ms` are optional whole-millisecond heat-soak holds for those zones,
default `0`. The soak waits are print-initialization settings, not per-layer timing: they
are read once from META (or from `PROF.settings` as profile defaults when a profile
supplies them), take no `bottom_*` form, do not interpolate, and are not overridden by
`META.sectors` entries or `LROV` payloads. Before layer 0 begins, each zone whose target
is present is brought to that target and then held at it for its soak wait; layer 0's
`wait_time_before_cure_ms` and exposure begin only after every requested zone's soak is
complete. If a zone's target temperature is absent or `null`, its soak wait is not
performed. The soak waits are separate from `wait_time_before_cure_ms`, which remains a
per-layer pause.

**Smart kinematics.** `smart_kinematics` is an optional top-level boolean, default `false`.
When `true`, firmware with compatible closed-loop sensors MAY shorten or replace a resolved
wait or a separation move using sensor feedback, with the file's resolved values as upper
bounds: a wait MAY end early once its sensor condition is met but MUST NOT last longer than
the resolved duration, and a separation move (platform lift or vat tilt down) MAY end early
once release is detected but MUST NOT exceed its resolved travel or speed. Exposures, masks,
layer geometry and layer order MUST NOT change, and retract and tilt up MUST still return the
platform and vat to the layer plane. Sensor algorithms, thresholds, timeouts and
force-sensor-specific fields belong to the printer vendor and live in a vendor `EXTD` chunk
under that vendor's `vendor_id` (for example Prusa Research's `0x5250`), not in META. When
`smart_kinematics` is `false` or absent, firmware MUST execute the resolved waits and motion
in full; a printer without compatible sensors executes them in full when the flag is `true`.
The flag is file-wide: it is not a timing field and `META.sectors` or `LROV` cannot override
it. `simultaneous_tilt_lift` is likewise file-wide and not a timing field.

**Field resolution for readers:**

1. Start with META's values as defaults for all layers. For a sector `>= 1`, its entry in `META.sectors` replaces META's value for every field it carries, so a sector resolves field by field; a sector with no entry, sector 0 included, resolves from META alone.
2. Apply bottom/transition blending over the ranges that sector resolves with: layers in its bottom range use bottom-prefixed values; layers in its transition range interpolate between bottom and normal values ([§8](14-layer-timing.md#8-per-layer-settings-model) defines the formula and which fields participate).
3. If the `(layer, sector)` pair's layer table entry carries a non-zero `first_lrov`, apply the fields that `LROV` chunk holds ([§4.5](08-print-control.md#45-lrov---layer-override-chunk)).
4. **Absent fields.** A field that META does not carry, that the sector's `META.sectors` entry does not supply for the sector and that the pair's `LROV` chunk does not override, resolves to `0` for a distance, speed, duration or tilt amount - a segment, tilt or pause that is not performed - and to `255` for `light_pwm`. Absent does not mean "whatever the implementation usually does": two readers must resolve the same file to the same numbers, so an encoder that leaves a field out is asking for zero. The one exception is a `bottom_*` field that has a normal counterpart: an absent one is not zero but the value its normal counterpart resolves to - for the interpolatable fields because the bottom and transition ranges blend the two forms of one quantity, and for `bottom_light_pwm` because the lamp does not go dark merely because the bottom variant was omitted. The layer counts have no bottom-prefixed counterpart (`bottom_layer_count` names the count itself) and are required in every base that resolves them. So an absent `bottom_lift_slow_distance_um` equals the resolved `lift_slow_distance_um` - not `0`, which would print the bottom layers with no peel at all - while an absent `lift_slow_distance_um` itself is `0`, because nothing else can supply it. A field with no meaning to zero is not in this class, and is absent rather than zero when META does not carry it: `chamber_temperature_c` and `vat_temperature_c` are targets the printer uses or does not, and the `cure_curve` is either present or not.

The heat-soak waits, `smart_kinematics` and `simultaneous_tilt_lift` are not per-layer fields
and are outside this resolution: they are read from META once ([§4.2](#42-meta---metadata-chunk)).

See [§8](14-layer-timing.md#8-per-layer-settings-model) for the complete layer timing pipeline.

**PWM.** `light_pwm` and `bottom_light_pwm` are duty values over a fixed range, `0` to
`255` inclusive, not an arbitrary integer: `255` is the lamp at full power and `128` is
about half. A value outside that range is invalid, wherever the field appears - META, a
`META.sectors` entry, an `LROV` payload or a `PROF`'s `settings` - and a validator rejects
it under `pwm.range` ([§11.2](17-validation.md#112-semantic-validation)). The range is
checked rather than clamped, because a duty of `3000` is a slicer that has confused a
percentage or a 16-bit scale for the field, and a reader that silently clamped it would
print at a different power from one that did not.

**Materials:** `materials` is the authoritative material library for this print.
`META.sectors[].material_index` indexes it and defaults to `0`. A single-material print carries
a one-element array and sector 0 uses element 0. If `materials` is absent, material
identity is unknown and consumers fall back to their own default.

**Sectors:** `sectors` is optional. An entry carries the base timing for one sector `>= 1` and
whatever identity that sector has; sector 0 has no entry, and a sector that has no entry
resolves from META alone with no material of its own - which is the default, since a sector
carries no material unless `material_index` says it does. Each entry is a JSON object with a
required `sector_id` (`>= 1`, unique among the entries); a file MUST NOT carry two entries
with the same `sector_id`. Every timing field is optional and inherited per field, and that
covers the layer counts like any other timing field: an entry may carry `bottom_layer_count`
and `transition_layer_count` of its own, and one that does is blended over **its own** bottom
and transition ranges. Its bottom range can be longer than META's, its transition steps land
on different layers, and two sectors in one file can disagree about where the bottom range
ends - which is the point, since a support material and a model resin rarely want the same
one ([§8](14-layer-timing.md#8-per-layer-settings-model)). When `material_index` is present
the referenced `materials` array MUST exist, be non-empty and contain that index. `color_rgba`
is a display hint that overrides the referenced material's color for this sector; it does not
affect exposure.

Lengths are integer micrometers, motion speeds are integer micrometers per minute (or
integer degrees per minute for vat tilt), and durations are integer milliseconds, so a
reader compares them exactly instead of within a tolerance. The one duration not in
milliseconds is META's `estimated_print_time_sec`, an informational estimate reported in
whole seconds: a print that runs for hours is not known to the millisecond, and reporting
one would claim a precision nothing in the format supports. An encoder holding a finer
value rounds to the nearest unit; nothing below one unit is expressible, and no field
carries a fractional micrometer, millisecond or second. `tilt_amount_pct` is also a whole
number, a percentage point from `0` to `100`. The remaining numeric fields - energy
densities, temperatures, percentages other than `tilt_amount_pct`, and densities - are
ordinary JSON numbers, and readers must accept both integer and floating-point syntax for
those. Readers must ignore unknown JSON keys.

Durations are whole numbers, and there are no exceptions to that: every `*_ms` field holds
an integer number of milliseconds and `estimated_print_time_sec` an integer number of
seconds. A value with a fractional part (`2500.5`, or `14400.5` for an estimate) is
invalid, and an encoder MUST write integer syntax. A reader MAY additionally reject
integral floating-point syntax such as `2500.0`; a file MUST NOT depend on which of the two
a reader does, so no file may carry `2500.0` where `2500` is meant.
