//! The slice job's metadata as LUMEN's `HEAD` and `META`.
//!
//! `SliceJobV3` carries geometry, resolution and anti-aliasing settings but no
//! timing and no printer identity: exposures, motion, waits and temperatures live in
//! the opaque `metadata_json` string the app layer builds (see
//! `src/features/slicing/rasterLayerZipExport.ts`), with plugin-local settings merged
//! in by the export orchestrator. This module reads that JSON and fills LUMEN's HEAD
//! (section 2) and META (section 5), which is the same job the CTB plugin's
//! `ctb_metadata.rs` does for its container.
//!
//! A value is looked up in the containment chain DragonFruit already writes:
//! `lumen.*` first, so the LUMEN settings profile (`materialSettings/`, registered by
//! `pluginDefinition.ts`) owns every field it defines, then the CTB-shaped `ctb.*` /
//! `export.ctb.*` keys, which a profile that was written for ChiTuBox carries and which
//! keep such a profile slicing LUMEN correctly without new settings, then the base
//! `material` node of the manifest.
//!
//! Units: LUMEN stores integer micrometers and whole milliseconds, and nothing below
//! one micrometer or one millisecond is expressible, so every value is converted and
//! rounded to the nearest unit here rather than truncated. The app's own settings
//! already speak LUMEN's motion model - `liftDistanceMm`/`liftDistance2Mm` are the two
//! segments of the peel, and the retract has its own pair - so the conversion is a unit
//! change and not a reshuffle.

use std::time::{SystemTime, UNIX_EPOCH};

use lumen::chunks::head::Head;
use lumen::json::{AntiAliasing, Material, Meta, Printer, ScaleCompensation, Slicer, Timing};
use serde_json::Value;

use crate::engine::SlicerV3Error;
use crate::types::SliceJobV3;

use super::lumen_types::{
    DEFAULT_LAYERS_PER_CHUNK, DEFAULT_TAG_PROBE, DEFAULT_ZSTD_LEVEL, ENCODER_NAME,
    SIMULTANEOUS_TILT_LIFT_PATH, SMART_KINEMATICS_PATH, USES_TILTING_VAT_PATH,
};

/// LUMEN's `META` requires these ten fields to be present (section 11.2), so every
/// one of them is written even when the job has nothing to say about it.
pub const HEAD_VERSION: u32 = 1;
/// `META.meta_version`: the schema version of the payload.
pub const META_VERSION: u32 = 1;

/// The settings key that asks for the scene to be embedded.
///
/// The LUMEN settings profile (`materialSettings/`) owns it, so it lives under
/// `lumen.*` and nowhere else: no ChiTuBox profile has an equivalent, which is why
/// both scene keys are read by their exact path rather than through the containers
/// the other settings fall back through.
pub const EMBED_VOXL_SCENE_PATH: &str = "lumen.embedVoxlScene";

/// The settings key that carries the scene's bytes, base64-encoded.
pub const VOXL_SCENE_PATH: &str = "lumen.voxlSceneBase64";

/// The settings key that turns the per-group encoding probe off.
///
/// Read by its exact `lumen.*` path, like the scene keys: no ChiTuBox profile has an
/// equivalent. Absent means on, so a profile that predates the key gets the smaller
/// file; a profile sets it to `false` when the print is going to a reader that
/// predates tag `0x03`.
pub const TAG_PROBE_PATH: &str = "lumen.tagProbe";

/// The settings keys that carry the per-axis scale compensation, in percent.
///
/// Read by their exact `lumen.*` paths, for the same reason the two scene keys are:
/// no ChiTuBox profile has an equivalent, so there is nothing to fall back through.
/// They are the only channel a value has into `META.scale_compensation_pct` today -
/// the material profile has carried `scaleCompensationPct` all along, but the slice
/// job has no field for it, so nothing fills these from the profile yet.
pub const SCALE_COMPENSATION_PATHS: [&str; 3] = [
    "lumen.scaleCompensationXPct",
    "lumen.scaleCompensationYPct",
    "lumen.scaleCompensationZPct",
];

/// Everything the encoder needs from the job besides the masks themselves.
pub struct LumenMetadata {
    pub head: Head,
    pub meta: Meta,
    pub layers_per_chunk: u32,
    pub zstd_level: i32,
    /// `lumen.tagProbe`: whether the writer weighs tag `0x03` against the tag
    /// `EncodeMode::Auto` picks for each layer group.
    pub tag_probe: bool,
    /// `lumen.embedVoxlScene`: whether this print's file should carry its scene.
    pub embed_voxl_scene: bool,
    /// `lumen.voxlSceneBase64`: the scene's bytes, base64, when the job carries them.
    ///
    /// Read here and left encoded: telling a VOXL payload from anything else is the
    /// writer's business, so the encoder decodes and validates it.
    pub voxl_scene_base64: Option<String>,
}

/// Containers a settings value may live in, most specific first.
///
/// `lumen` and its `timing` child are where the LUMEN settings profile puts the
/// motion, wait, PWM and temperature values it owns; the `ctb` and `export.ctb`
/// entries keep a profile written for ChiTuBox working; `material` is the manifest's
/// own node, which holds the base exposures and the first lift segment.
const CONTAINERS: [&str; 9] = [
    "lumen",
    "lumen.timing",
    "export.lumen",
    "export.lumen.timing",
    "ctb",
    "ctb.timing",
    "export.ctb",
    "export.ctb.timing",
    "material",
];

/// The job's `metadata_json`, read as a tree.
struct Values {
    root: Value,
}

impl Values {
    fn new(json: &str) -> Self {
        Self {
            root: serde_json::from_str(json).unwrap_or(Value::Null),
        }
    }

    /// Resolve a dotted path, e.g. `printer.buildVolumeMm.height`.
    fn at(&self, path: &str) -> Option<&Value> {
        let mut current = &self.root;
        for part in path.split('.') {
            current = current.get(part)?;
        }
        Some(current)
    }

    /// A number carried under `key`, from the first container that has one.
    ///
    /// A JSON string that spells a number counts. The app's settings merge stringifies
    /// every value a `select` field carries, so the compression choice reaches the job
    /// as `"6"` where a `number` field's value reaches it as `6`; reading only JSON
    /// numbers would leave such a field doing nothing at all and the encoder on its
    /// default. Nothing else about the lookup changes: a key that holds something that
    /// is not a number, in any container, is still skipped.
    fn number(&self, key: &str) -> Option<f64> {
        CONTAINERS
            .iter()
            .find_map(|container| self.at(container)?.get(key).and_then(as_number))
    }

    /// A dotted path read as a number.
    fn number_at(&self, path: &str) -> Option<f64> {
        self.at(path)?.as_f64()
    }

    /// A dotted path read as a string.
    fn text_at(&self, path: &str) -> Option<String> {
        self.at(path)?.as_str().map(str::to_string)
    }

    /// A dotted path read as an unsigned integer, tolerating a float spelling.
    fn unsigned_at(&self, path: &str) -> Option<u32> {
        let value = self.at(path)?;
        value
            .as_u64()
            .or_else(|| value.as_f64().map(|number| number as u64))
            .and_then(|number| u32::try_from(number).ok())
    }

    /// A dotted path read as a boolean, false when it is absent.
    ///
    /// The export orchestrator coerces a `boolean` field to a JSON boolean before it
    /// writes it, so anything else under the path - a string, a number, a node - is a
    /// profile that was written by hand, and reading `"false"` as false is the only
    /// interpretation that cannot turn the feature on behind the user's back.
    fn boolean_at(&self, path: &str) -> bool {
        self.boolean_or(path, false)
    }

    /// A dotted path read as a boolean, with the answer when it is absent.
    fn boolean_or(&self, path: &str, default: bool) -> bool {
        self.at(path).and_then(Value::as_bool).unwrap_or(default)
    }
}

/// A JSON value as a number: a number, or a string spelling one.
///
/// The string form exists for the fields a `select` owns, which the app's settings
/// merge writes as strings; see [`Values::number`].
fn as_number(value: &Value) -> Option<f64> {
    value
        .as_f64()
        .or_else(|| value.as_str()?.trim().parse::<f64>().ok())
        .filter(|number| number.is_finite())
}

/// Round to the nearest whole unit, never below zero and never overflowing.
///
/// LUMEN has no sub-unit precision (section 2), so this is the only rounding the
/// conversion is allowed to do: a 2.0005 mm lift is 2001 um, not 2000.
fn whole(value: f64) -> u32 {
    if !value.is_finite() || value <= 0.0 {
        return 0;
    }
    let rounded = value.round();
    if rounded >= f64::from(u32::MAX) {
        u32::MAX
    } else {
        rounded as u32
    }
}

/// Millimeters to micrometers.
fn um_from_mm(millimeters: f64) -> u32 {
    whole(millimeters * 1000.0)
}

/// Seconds to whole milliseconds.
fn ms_from_sec(seconds: f64) -> u32 {
    whole(seconds * 1000.0)
}

/// A percentage to LUMEN's `0`-`100` tilt-travel scale.
fn tilt_percent(percent: f64) -> u32 {
    whole(percent).min(100)
}

/// A percentage to LUMEN's `0`-`255` PWM scale.
fn pwm_from_percent(percent: f64) -> u32 {
    if !percent.is_finite() || percent <= 0.0 {
        return 0;
    }
    ((percent * 2.55).round() as i64).clamp(0, 255) as u32
}

/// A burn-in wait only a non-zero value overrides, in whole milliseconds.
///
/// The advanced waits are overrides rather than values, and that is what makes
/// section 8's rule reachable for them: DragonFruit's settings merge writes every
/// field of the schema with its default, so no profile can leave one of these keys
/// out and `0` is the only way the page can say "the burn-in layers keep the normal
/// pause". ChiTuBox's own reader reads a bottom value the same way when it is `<= 0`,
/// for instance its retract speeds. The first key carrying a positive number wins,
/// and a job that carries none leaves the field out of META so the reader falls back
/// to the normal counterpart.
fn override_wait_ms(values: &Values, keys: &[&str]) -> Option<u32> {
    keys.iter().find_map(|key| {
        values
            .number(key)
            .map(ms_from_sec)
            .filter(|milliseconds| *milliseconds > 0)
    })
}

/// `HEAD` and `META` for this job.
pub fn build(job: &SliceJobV3) -> Result<LumenMetadata, SlicerV3Error> {
    // The engine hands the encoder runs at the source raster resolution, one run
    // list per layer covering the whole frame. LUMEN stores masks on the display
    // grid and a reader applies no flip or unpack (section 2), so the two grids must
    // be the same thing: they are whenever the job is not packed, and a packed job
    // would need a HEAD whose display grid is not the run stream's.
    if job.x_packing_mode != "none" {
        return Err(SlicerV3Error::UnsupportedOutput(format!(
            "the LUMEN encoder stores masks on the display grid, so it cannot write a job packed as {}",
            job.x_packing_mode
        )));
    }

    let values = Values::new(&job.metadata_json);
    let width = job.source_width_px;
    let height = job.source_height_px;
    let total_layers = job.total_layers;

    let layer_height_um = {
        let from_job = um_from_mm(f64::from(job.layer_height_mm));
        if from_job > 0 {
            from_job
        } else {
            um_from_mm(values.number("layerHeightMm").unwrap_or(0.0))
        }
    };

    let created_unix_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);

    // Build volume: the plate comes from the job, the Z height only from the
    // printer node. Without it, the tallest thing the job can represent is the stack
    // it was asked to slice.
    let build_width_um = um_from_mm(f64::from(job.build_width_mm));
    let build_depth_um = um_from_mm(f64::from(job.build_depth_mm));
    let stacked_height_um = (layer_height_um as u64 * total_layers as u64).min(u64::from(u32::MAX)) as u32;
    let build_height_um = values
        .number_at("printer.buildVolumeMm.height")
        .map(um_from_mm)
        .filter(|height| *height > 0)
        .unwrap_or(stacked_height_um);

    let head = Head {
        head_version: HEAD_VERSION,
        encoder_name: ENCODER_NAME.to_string(),
        created_unix_sec,
        display_width_px: width,
        display_height_px: height,
        build_width_um,
        build_depth_um,
        build_height_um,
        layer_height_um,
        total_layers,
    };

    let mut timing = Timing {
        layer_height_um: Some(layer_height_um),
        normal_exposure_ms: Some(ms_from_sec(values.number("normalExposureSec").unwrap_or(0.0))),
        bottom_exposure_ms: Some(ms_from_sec(values.number("bottomExposureSec").unwrap_or(0.0))),
        bottom_layer_count: Some(values.number("bottomLayerCount").unwrap_or(0.0) as u32),
        transition_layer_count: Some(values.number("transitionLayerCount").unwrap_or(0.0) as u32),
        ..Timing::default()
    };

    // Motion. LUMEN keeps the peel and the remainder as two segments per direction
    // (section 8), and DragonFruit's settings already carry both, so these map one to
    // one. A second segment of zero is the specification's way of saying the motion is
    // single-stage, which is what a profile that leaves the fast segment at zero asks
    // for.
    timing.lift_slow_distance_um = Some(um_from_mm(values.number("liftDistanceMm").unwrap_or(0.0)));
    timing.lift_slow_speed_um_min = Some(um_from_mm(values.number("liftSpeedMmMin").unwrap_or(0.0)));
    timing.lift_fast_distance_um = Some(um_from_mm(values.number("liftDistance2Mm").unwrap_or(0.0)));
    timing.lift_fast_speed_um_min = Some(um_from_mm(values.number("liftSpeed2MmMin").unwrap_or(0.0)));

    let lift_distance_mm = values.number("liftDistanceMm").unwrap_or(0.0);
    let retract_distance_mm = values
        .number("retractDistanceMm")
        .filter(|value| *value > 0.0)
        .unwrap_or(lift_distance_mm);
    timing.retract_fast_distance_um = Some(um_from_mm(retract_distance_mm));
    timing.retract_fast_speed_um_min = Some(um_from_mm(values.number("retractSpeedMmMin").unwrap_or(0.0)));
    timing.retract_slow_distance_um = Some(um_from_mm(values.number("retractDistance2Mm").unwrap_or(0.0)));
    timing.retract_slow_speed_um_min = Some(um_from_mm(values.number("retractSpeed2MmMin").unwrap_or(0.0)));

    // The bottom motion is where section 8's rule bites, and it is the one rule in
    // this module that a plain `unwrap_or(0.0)` breaks: a `bottom_*` field that is
    // absent equals its normal counterpart, so a job that says nothing about bottom
    // lift asks for the normal lift on those layers. Writing the zero a missing key
    // would convert to instead claims a machine that lifts and retracts nowhere on
    // the burn-in layers, which is a different print. These stay values rather than
    // overrides, so a zero a profile does write is written through: on a two-stage
    // page it is how a single-stage motion is spelled, and section 8 says so.
    timing.bottom_lift_slow_distance_um = values.number("bottomLiftDistanceMm").map(um_from_mm);
    timing.bottom_lift_slow_speed_um_min = values.number("bottomLiftSpeedMmMin").map(um_from_mm);
    timing.bottom_lift_fast_distance_um = values.number("bottomLiftDistance2Mm").map(um_from_mm);
    timing.bottom_lift_fast_speed_um_min = values.number("bottomLiftSpeed2MmMin").map(um_from_mm);
    timing.bottom_retract_fast_distance_um = values.number("bottomRetractDistanceMm").map(um_from_mm);
    timing.bottom_retract_fast_speed_um_min = values.number("bottomRetractSpeedMmMin").map(um_from_mm);
    // ChiTuBox's second retract *height* is the same quantity as LUMEN's slow retract
    // *distance* - a distance the platform travels, named for where it ends - bottom or
    // not, which is why this key maps here beside the normal-lift one above.
    timing.bottom_retract_slow_distance_um = values.number("bottomRetractHeight2Mm").map(um_from_mm);
    timing.bottom_retract_slow_speed_um_min = values.number("bottomRetractSpeed2MmMin").map(um_from_mm);

    // Waits. LUMEN has no light-off field because the quantity is already here under
    // its own name: a light-off delay is the pause after the cure, which is
    // `wait_time_after_cure_ms`, so a profile that carries the older key keeps its
    // timing.
    timing.wait_time_before_cure_ms = Some(ms_from_sec(values.number("waitTimeBeforeCureSec").unwrap_or(0.0)));
    timing.wait_time_after_cure_ms = Some(ms_from_sec(
        values
            .number("waitTimeAfterCureSec")
            .or_else(|| values.number("lightOffDelaySec"))
            .unwrap_or(0.0),
    ));
    timing.wait_time_after_lift_ms = Some(ms_from_sec(values.number("waitTimeAfterLiftSec").unwrap_or(0.0)));
    // The bottom waits are overrides: a profile that leaves them out, and a page whose
    // default 0 reaches the merge like any other field it writes, both mean the
    // burn-in layers keep the normal pauses, so neither writes a field.
    timing.bottom_wait_time_before_cure_ms =
        override_wait_ms(&values, &["bottomWaitTimeBeforeCureSec"]);
    timing.bottom_wait_time_after_cure_ms =
        override_wait_ms(&values, &["bottomWaitTimeAfterCureSec", "bottomLightOffDelaySec"]);
    timing.bottom_wait_time_after_lift_ms = override_wait_ms(&values, &["bottomWaitTimeAfterLiftSec"]);

    // Vat tilting (section 4.2, v1.1). The tilt fields are optional and an
    // absent one resolves to zero, which is what an all-zero page means: no
    // tilt cycle. The bottom variants are overrides - zero inherits the normal
    // counterpart - so only a positive value is written, the same rule the
    // burn-in waits use above. `uses_tilting_vat` is then raised whenever any
    // tilt value asks for a tilting vat, because the capability flag cannot be
    // false while META carries non-zero tilt fields (`tilt.capability_flag`).
    timing.tilt_amount_pct = values
        .number("tiltAmountPct")
        .map(tilt_percent)
        .filter(|percent| *percent > 0);
    timing.tilt_down_speed_deg_min = values
        .number("tiltDownSpeedDegMin")
        .map(whole)
        .filter(|speed| *speed > 0);
    timing.tilt_up_speed_deg_min = values
        .number("tiltUpSpeedDegMin")
        .map(whole)
        .filter(|speed| *speed > 0);
    timing.bottom_tilt_amount_pct = values
        .number("bottomTiltAmountPct")
        .map(tilt_percent)
        .filter(|percent| *percent > 0);
    timing.bottom_tilt_down_speed_deg_min = values
        .number("bottomTiltDownSpeedDegMin")
        .map(whole)
        .filter(|speed| *speed > 0);
    timing.bottom_tilt_up_speed_deg_min = values
        .number("bottomTiltUpSpeedDegMin")
        .map(whole)
        .filter(|speed| *speed > 0);
    let tilt_requested = [
        timing.tilt_amount_pct,
        timing.tilt_down_speed_deg_min,
        timing.tilt_up_speed_deg_min,
        timing.bottom_tilt_amount_pct,
        timing.bottom_tilt_down_speed_deg_min,
        timing.bottom_tilt_up_speed_deg_min,
    ]
    .into_iter()
    .flatten()
    .any(|value| value > 0);
    let uses_tilting_vat = values.boolean_at(USES_TILTING_VAT_PATH) || tilt_requested;
    let smart_kinematics = values.boolean_at(SMART_KINEMATICS_PATH);
    let simultaneous_tilt_lift = values.boolean_at(SIMULTANEOUS_TILT_LIFT_PATH);

    let light_pwm = pwm_from_percent(values.number("projectorPwmPercent").unwrap_or(0.0));
    if light_pwm > 0 {
        timing.light_pwm = Some(light_pwm);
    }
    // PWM carries the same rule as the waits: a job that does not carry the key, or
    // carries it as zero, is asking for the normal layer's power (section 8) rather
    // than for burn-in layers that never light.
    timing.bottom_light_pwm = values
        .number("bottomProjectorPwmPercent")
        .map(pwm_from_percent)
        .filter(|pwm| *pwm > 0);

    // Temperatures. These have no ChiTuBox counterpart to convert or rename, so they
    // are read as plain numbers and written as they come: Celsius, in a fractional
    // unit, not one of the integer micrometer or millisecond scales above. Only a key
    // the job actually carries produces a field, so a job without one leaves META
    // without a temperature and the printer keeps its own default (unheated).
    // `cure_curve` is deliberately never set: it is an object, not a settings field.
    timing.chamber_temperature_c = values.number("chamberTemperatureC");
    timing.vat_temperature_c = values.number("vatTemperatureC");
    timing.chamber_heat_soak_wait_ms = values
        .number("chamberHeatSoakWaitSec")
        .map(ms_from_sec)
        .filter(|wait| *wait > 0);
    timing.vat_heat_soak_wait_ms = values
        .number("vatHeatSoakWaitSec")
        .map(ms_from_sec)
        .filter(|wait| *wait > 0);

    // Scale compensation, one axis per field and the three written together. A page
    // whose three values are all zero - the default, and all the page can say while
    // nothing applies a compensation - leaves META without the object rather than
    // claiming zero compensation over a profile that carries an axis of its own; the
    // same "zero is not overriding" rule the burn-in waits follow. An axis the job
    // says nothing about counts as zero, so one axis set is enough to write all three.
    let scale_compensation_pct = {
        let [x, y, z] =
            SCALE_COMPENSATION_PATHS.map(|path| values.number_at(path).unwrap_or(0.0));
        (x != 0.0 || y != 0.0 || z != 0.0).then_some(ScaleCompensation { x, y, z })
    };

    // The printer node, as the manifest writes it. Pixel pitch is not carried, so it
    // is derived from the plate and the panel, which is the same derivation the
    // engine's own `xy_pixel_pitch_mm` helper makes.
    let pixel_size_um = if width > 0 && build_width_um > 0 {
        Some((build_width_um as u64 / width as u64).min(u64::from(u32::MAX)) as u32)
    } else {
        None
    };
    let bit_depth = values
        .unsigned_at("printer.bitDepth.bits")
        .or_else(|| values.unsigned_at("printer.bitDepth"));
    let printer = Printer {
        name: values.text_at("printer.name"),
        display_width_px: Some(width),
        display_height_px: Some(height),
        pixel_size_um,
        build_width_um: Some(build_width_um),
        build_depth_um: Some(build_depth_um),
        build_height_um: Some(build_height_um),
        bit_depth,
        uses_tilting_vat: uses_tilting_vat.then_some(true),
        ..Printer::default()
    };

    // The material library, when the job names a material. An entry's name must be
    // non-empty, so an unnamed material is left out rather than written blank; the
    // app-level material id has no schema field of its own and rides in `extra`,
    // which section 10.2 preserves.
    let materials = values
        .text_at("material.name")
        .filter(|name| !name.trim().is_empty())
        .map(|name| {
            let mut extra = serde_json::Map::new();
            if let Some(id) = values.text_at("material.id") {
                extra.insert("id".to_string(), Value::String(id));
            }
            vec![Material {
                name,
                brand: None,
                family: None,
                density_g_ml: None,
                color_rgba: None,
                bottle_price: None,
                bottle_capacity_ml: None,
                extra,
            }]
        });

    let anti_aliasing = AntiAliasing {
        enabled: Some(!job.anti_aliasing_level.eq_ignore_ascii_case("off")),
        level: aa_level(&job.anti_aliasing_level),
        mode: Some(job.anti_aliasing_mode.to_ascii_lowercase()).filter(|mode| !mode.is_empty()),
        minimum_alpha_percent: Some(f64::from(job.minimum_aa_alpha_percent)),
        blur_brush_radius_px: Some(job.blur_brush_radius_px),
        blur_brush_kernel: Some(job.blur_brush_kernel.clone()).filter(|kernel| !kernel.is_empty()),
        blur_brush_sigma_x: Some(job.blur_brush_sigma_x),
        blur_brush_sigma_y: Some(job.blur_brush_sigma_y),
        dither_enabled: Some(job.dither_enabled),
        ..AntiAliasing::default()
    };

    let meta = Meta {
        meta_version: Some(META_VERSION),
        timing,
        materials,
        printer: Some(printer),
        anti_aliasing: Some(anti_aliasing),
        scale_compensation_pct,
        smart_kinematics: smart_kinematics.then_some(true),
        simultaneous_tilt_lift: simultaneous_tilt_lift.then_some(true),
        slicer: Some(Slicer {
            // The app that sliced the job, as it says in the job. This file is
            // compiled into the slicing engine, so `CARGO_PKG_VERSION` here is the
            // engine's version, not the app's; with no version in the job, write
            // none rather than that.
            name: Some(
                values
                    .text_at("slicer.name")
                    .unwrap_or_else(|| "DragonFruit".to_string()),
            ),
            version: values.text_at("slicer.version"),
            url: Some("https://dragonfruit-slicer.com".to_string()),
            ..Slicer::default()
        }),
        ..Meta::default()
    };

    Ok(LumenMetadata {
        head,
        meta,
        layers_per_chunk: values
            .number("layersPerChunk")
            .map(whole)
            .filter(|chunk| *chunk > 0)
            .unwrap_or(DEFAULT_LAYERS_PER_CHUNK),
        zstd_level: values
            .number("zstdLevel")
            .map(|level| (level.round() as i64).clamp(1, 22) as i32)
            .unwrap_or(DEFAULT_ZSTD_LEVEL),
        tag_probe: values.boolean_or(TAG_PROBE_PATH, DEFAULT_TAG_PROBE),
        // The embedded scene. Both keys are read whatever the flag says, so the
        // encoder can tell "off, with a payload nobody asked for" - which it ignores -
        // from "on, with no payload", which is an error rather than a file that
        // silently lacks the scene the profile promised.
        embed_voxl_scene: values.boolean_at(EMBED_VOXL_SCENE_PATH),
        voxl_scene_base64: values.text_at(VOXL_SCENE_PATH),
    })
}

/// The factor in an AA level spelled `Off`, `2x`, `4x`, or as a bare number.
fn aa_level(level: &str) -> Option<u32> {
    let digits: String = level.chars().take_while(char::is_ascii_digit).collect();
    digits.parse::<u32>().ok().filter(|factor| *factor > 1)
}
