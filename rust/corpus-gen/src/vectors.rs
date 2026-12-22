//! The corpus: the eighteen valid vectors, the deliberate defects, and the manifest.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::container;
use crate::json;
use crate::obj;
use crate::payload::{self, Extd, ProfOverrides, ProfSettings};
use crate::png;
use crate::ree;
use crate::vector::{self, Built, CryptoSpec, Override, Role, VectorSpec};
use crate::{FORMAT_REVISION, ZSTD_LAYER_LEVEL, ZSTD_SMALL_LEVEL};

/// What the manifest says about the bytes an implementer can and cannot rely on.
const NOTE: &str = "Compressed payload bytes depend on the zstd version and level. \
Uncompressed structures (HEAD, AUTH, LTBL, LAYR's version field, LHAS, REE \
streams, directory, trailer) are exact. Sealed units are exact too: every nonce, \
salt and key is derived from a fixed SHAKE-256 seed, so regeneration is \
deterministic. Those values are public test data; real encoders must draw them from \
a CSPRNG.";

/// Generate the corpus and print what was written.
///
/// The exit code is the producer's: zero when the whole corpus was written.
pub fn run() -> i32 {
    assert_eq!(
        crc32c::crc32c(b"123456789"),
        0xE306_9283,
        "CRC-32C self-test failed"
    );

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors");
    let valid_dir = root.join("valid");
    let invalid_dir = root.join("invalid");
    fs::create_dir_all(&valid_dir).expect("valid directory");
    fs::create_dir_all(&invalid_dir).expect("invalid directory");

    let mut manifest_valid: Vec<Value> = Vec::new();
    for built in valid_vectors() {
        let name = built.meta["name"]
            .as_str()
            .expect("a named vector")
            .to_owned();
        let file = format!("valid/{name}.lumen");
        fs::write(valid_dir.join(format!("{name}.lumen")), &built.raw).expect("vector file");
        let meta = json::merge(built.meta.clone(), &[("file", Value::from(file.clone()))]);
        println!(
            "wrote {:<28} {:>6} bytes, {:>2} chunks, {} LAYR chunks",
            file,
            built.raw.len(),
            meta["chunk_count"].as_u64().expect("a chunk count"),
            meta["layr_chunks"]
                .as_array()
                .expect("a LAYR chunk list")
                .len()
        );
        manifest_valid.push(meta);
    }

    let mut manifest_invalid: Vec<Value> = Vec::new();

    // The invalid vectors are cut from the files above.
    let binary_basic = binary_basic();
    let multi = multi_sector();
    let overridden = layer_overrides();
    let dictionary = dict_multi_block();
    let encrypted_password = encrypted_password();
    let encrypted_crypto = encrypted_password.meta["crypto"].clone();
    let ltbl = binary_basic.layout.offset(b"LTBL");

    // x01: the header's entry_count does not match the table
    let mut b = binary_basic.raw.clone();
    let entry_count = container::read_u32(&b, ltbl + container::LTBL_ENTRY_COUNT);
    container::write_u32(&mut b, ltbl + container::LTBL_ENTRY_COUNT, entry_count + 1);
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "ltbl-entry-count",
            "LTBL's entry_count says seven while the table holds six entries, so the table does not end where the header says it does.",
            "ltbl.entry_count",
            container::repack(&b, &binary_basic.layout),
        )
        .base("binary-basic"),
    );

    // x02: an entry that claims a following entry that is not there
    let mut b = binary_basic.raw.clone();
    let last_entry = ltbl + container::LTBL_HEADER_SIZE + 5 * container::LTBL_ENTRY_SIZE;
    container::write_u32(&mut b, last_entry + container::LTBL_ADDITIONAL_SECTORS, 1);
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "ltbl-entry-count-overrun",
            "The last entry claims one further entry for its layer, so the sum of 1 + additional_sector_count over the layers' first entries runs one past the table the header declares.",
            "ltbl.entry_count",
            container::repack(&b, &binary_basic.layout),
        )
        .base("binary-basic"),
    );

    // x03: sector ids that descend within a layer
    let three_sector = three_sector_source();
    let three_ltbl = three_sector.layout.offset(b"LTBL");
    let mut b = three_sector.raw.clone();
    let first = three_ltbl + container::LTBL_HEADER_SIZE + container::LTBL_ENTRY_SIZE;
    let second = first + container::LTBL_ENTRY_SIZE;
    container::write_u32(&mut b, first + container::LTBL_SECTOR_ID, 2);
    container::write_u32(&mut b, second + container::LTBL_SECTOR_ID, 1);
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "ltbl-sector-ids-descending",
            "Layer 0 carries sectors 0, 1 and 2, and its last two entries are written in the order 0, 2, 1: the ids descend where the table requires them to ascend.",
            "ltbl.sector_ids_ascending",
            container::repack(&b, &three_sector.layout),
        ),
    );

    // x04: the same sector twice in one layer
    let multi_ltbl = multi.layout.offset(b"LTBL");
    let mut b = multi.raw.clone();
    let second = multi_ltbl + container::LTBL_HEADER_SIZE + container::LTBL_ENTRY_SIZE;
    container::write_u32(&mut b, second + container::LTBL_SECTOR_ID, 0);
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "ltbl-sector-id-duplicate",
            "Layer 0's two entries both name sector 0, so the layer carries one sector twice instead of two sectors once.",
            "ltbl.sector_id_unique",
            container::repack(&b, &multi.layout),
        )
        .base("multi-sector"),
    );

    // x05: a layer whose first entry is not sector 0
    let mut b = multi.raw.clone();
    let single = multi_ltbl + container::LTBL_HEADER_SIZE + 2 * container::LTBL_ENTRY_SIZE;
    container::write_u32(&mut b, single + container::LTBL_SECTOR_ID, 3);
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "ltbl-first-entry-not-sector-zero",
            "Layer 1's only entry names sector 3. Sector 0 is primary and implicitly present on every layer with data, so a layer's first entry is sector 0's.",
            "ltbl.first_entry_is_sector_zero",
            container::repack(&b, &multi.layout),
        )
        .base("multi-sector"),
    );

    // x06: first_layr that is not a LAYR chunk
    let mut b = binary_basic.raw.clone();
    container::write_u32(
        &mut b,
        ltbl + container::LTBL_HEADER_SIZE + container::LTBL_FIRST_LAYR,
        2,
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "ltbl-first-layr-not-layr",
            "Entry 0 names directory index 2, which is the LTBL chunk itself, so the slice has no frame to be read out of.",
            "ltbl.first_layr_in_range",
            container::repack(&b, &binary_basic.layout),
        )
        .base("binary-basic"),
    );

    // x07: a slice that runs past the end of its frame
    let mut b = binary_basic.raw.clone();
    let entry = ltbl + container::LTBL_HEADER_SIZE + container::LTBL_ENTRY_SIZE;
    container::write_u32(&mut b, entry + container::LTBL_DATA_SIZE, 0x00FF_FFFF);
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "ltbl-offset-past-frame",
            "Entry 1 claims 0x00FFFFFF bytes even though it is the last slice of the frame it names, so its end lies past the frame's decompressed output.",
            "ltbl.offset_within_chunk",
            container::repack(&b, &binary_basic.layout),
        )
        .base("binary-basic"),
    );

    // x08: two slices of one frame that overlap
    let mut b = binary_basic.raw.clone();
    let third = ltbl + container::LTBL_HEADER_SIZE + 3 * container::LTBL_ENTRY_SIZE;
    container::write_u32(&mut b, third + container::LTBL_DATA_OFFSET, 0);
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "ltbl-slices-overlap",
            "Entries 2 and 3 are two slices of one frame and both now start at offset 0, so layers 2 and 3 would be read out of the same bytes.",
            "ltbl.slices_disjoint",
            container::repack(&b, &binary_basic.layout),
        )
        .base("binary-basic"),
    );

    // x09: an entry that says a point has no overrides while its chunk is there
    let overridden_ltbl = overridden.layout.offset(b"LTBL");
    let mut b = overridden.raw.clone();
    let entry = overridden_ltbl + container::LTBL_HEADER_SIZE + 2 * container::LTBL_ENTRY_SIZE;
    container::write_u32(&mut b, entry + container::LTBL_FIRST_LROV, 0);
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "ltbl-first-lrov-zero",
            "Layer 2's entry names no LROV chunk although the file carries one for that point: first_lrov is 0 exactly when a (layer, sector) has no overrides. Because an LROV payload carries no identity, that chunk is now unreachable - this file violates lrov.orphan as well, and the check order decides which is reported.",
            "ltbl.first_lrov_null",
            container::repack(&b, &overridden.layout),
        )
        .base("layer-overrides"),
    );

    // x10: first_lrov that is not an LROV chunk
    let mut b = binary_basic.raw.clone();
    container::write_u32(
        &mut b,
        ltbl + container::LTBL_HEADER_SIZE + container::LTBL_FIRST_LROV,
        2,
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "ltbl-first-lrov-not-lrov",
            "Entry 0 names directory index 2, which is the LTBL chunk, as the override set of its point, so the entry points at a chunk that carries no overrides.",
            "ltbl.first_lrov_in_range",
            container::repack(&b, &binary_basic.layout),
        )
        .base("binary-basic"),
    );

    // x12: an LROV chunk no entry names
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "lrov-orphan-chunk",
            "The file carries an LROV chunk that no entry names. An LROV payload carries no layer and no sector - the entry that names the chunk is what places it - so these overrides can never be applied to anything, and a reader that silently ignores them prints the wrong timings.",
            "lrov.orphan",
            orphan_lrov_vector(),
        ),
    );

    // x13: an LROV payload that is not a JSON object
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "lrov-not-json",
            "An LROV payload is truncated JSON, so the override set cannot be read at all.",
            "lrov.json",
            lrov_raw_vector(b"{ \"normal_exposure_ms\": 2800,"),
        ),
    );

    // x14: a fractional wait time in an override
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "lrov-wait-fractional",
            "An LROV payload carries wait_time_before_cure_ms = 500.5. A wait time is a whole \
number of milliseconds, so a fractional value is not a duration this format \
can express.",
            "lrov.time_integer",
            override_vector(vec![Override {
                layer: 2,
                sector_id: 0,
                fields: vec![
                    ("normal_exposure_ms", Value::from(2800)),
                    ("wait_time_before_cure_ms", Value::from(500.5)),
                ],
            }]),
        ),
    );

    // x15: the non-canonical run_count == 0 all-black form (decodable, not canonical)
    let source = vector::build_vector(&VectorSpec {
        name: "x-source",
        description: "source",
        display: (64, 48),
        layers: vector::repeated(4, &[(0, 0, 0)]),
        layers_per_chunk: 2,
        force_run_count_zero: vec![0],
        ..Default::default()
    });
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "run-count-zero-all-black",
            "Layer 0 stores all-black as tag 0x00 with run_count 0 instead of the empty-layer form.",
            "ree.no_run_count_zero",
            source.raw,
        )
        .strict_only(),
    );

    // x16: an all-binary slice stored as split REE, whose overlay is empty (strict)
    let source = vector::build_vector(&VectorSpec {
        name: "x-source",
        description: "source",
        display: (64, 48),
        layers: vec![
            // Layer 0 is one run of 0xFF under tag 0x02: the stream a strict
            // reader rejects, everything else about the file conforming.
            vec![vec![(0, 3072, 255)]],
            vec![vec![(0, 300, 255)]],
            vec![vec![(0, 100, 128)]],
            vec![vec![(500, 600, 255)]],
        ],
        layers_per_chunk: 2,
        force_split: vec![0],
        ..Default::default()
    });
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "split-all-binary",
            "Layer 0 is one run of 0xFF stored as tag 0x02 with an empty overlay, where section 5.7 requires tag 0x00 for a slice whose pixels are all 0x00/0xFF: the split form has no anti-aliasing to carry and is strictly larger.",
            "ree.split_all_binary",
            source.raw,
        )
        .strict_only(),
    );

    // attach: an escape at the first pixel of its core run, where an escape has
    // to be strictly inside one (hard)
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "attach-escape-at-run-start",
            "Layer 0's first anti-aliased pixel is the pixel its core run opens on, and the stream writes it as an escape. An escape has to be strictly inside its run: the pixel a run opens on is what the run's own first attachment bit describes, and a bit costs nothing where a position costs a varint.",
            "ree.attach_positions",
            attach_defect_vector(ree::AttachedDefect::EscapeAtRunStart, &[(0, 8, 200), (8, 128, 255)]).raw,
        ),
    );

    // attach: two escapes at one position, so the positions do not strictly
    // increase (hard)
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "attach-escapes-not-increasing",
            "Two of layer 0's escapes carry the same position, so the escape positions do not strictly increase and the pixel between them is placed twice. The delta that follows the repeat is 0, which is how a stream reaches a position it has already been to.",
            "ree.attach_positions",
            attach_defect_vector(ree::AttachedDefect::EscapeRepeat, &[(50, 53, 200), (53, 200, 255)]).raw,
        ),
    );

    // attach: a count one pixel short of the walk (hard)
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "attach-pixel-count-short",
            "Layer 0's aa_pixel_count is one less than the number of pixels its attachment bits and escapes place, so the overlay it counts is not the overlay it describes and the last pixel of the walk has no value in the stream at all.",
            "ree.attach_count",
            attach_defect_vector(ree::AttachedDefect::CountShort, &[(0, 8, 200), (8, 128, 255)]).raw,
        ),
    );

    // attach: an overlay value stored in two bytes (hard)
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "attach-value-not-byte",
            "The first entry of layer 0's aa_values is 0x100. An overlay value is a byte: only the first entry is stored as a value at all, and every later one is a difference, which the planes may spread over several bytes - but not the value itself.",
            "ree.attach_count",
            attach_defect_vector(ree::AttachedDefect::ValueNotByte, &[(0, 8, 200), (8, 128, 255)]).raw,
        ),
    );

    // attach: a run of one pixel setting both of its bits (strict)
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "attach-single-pixel-two-bits",
            "A core run of layer 0 is one anti-aliased pixel long and sets both of its attachment bits, so both of them describe that single pixel. A run of one pixel leaves its second bit clear: the pixel is both ends of the run, and one pixel is described once.",
            "ree.attach_bits",
            attach_defect_vector(ree::AttachedDefect::SinglePixelBothBits, &[(100, 101, 200)]).raw,
        )
        .strict_only(),
    );

    // attach: an overlay value of 0x00, which is not an anti-aliased value (strict)
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "attach-value-binary",
            "An overlay value of layer 0 is 0x00, which is a value the core already carries and not an anti-aliased value at all: a pixel the core describes need not be written over it, so an overlay of 0x00 costs a position and a value to say nothing.",
            "ree.attach_threshold",
            attach_defect_vector(ree::AttachedDefect::ValueBinary, &[(0, 8, 100), (8, 128, 255)]).raw,
        )
        .strict_only(),
    );

    // attach: an overlay value that thresholds to the core run's other value (strict)
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "attach-value-other-side",
            "An overlay value of layer 0 is 0x40 where the core run it sits in is 0xFF, so it thresholds to the other value than the run it is placed in. The core is the threshold of the layer, and an overlay value that disagrees with the run it overwrites makes the core something else.",
            "ree.attach_threshold",
            attach_defect_vector(ree::AttachedDefect::ValueOtherSide, &[(0, 8, 200), (8, 128, 255)]).raw,
        )
        .strict_only(),
    );

    // x17: a LAYR container whose version is not 1
    let mut b = binary_basic.raw.clone();
    container::write_u32(&mut b, layr_of(&binary_basic), 2);
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "layr-container-version",
            "A LAYR container declares version 2, which no reader implements; the frame behind it is well formed, so only the version refuses the file.",
            "layr.version",
            container::repack(&b, &binary_basic.layout),
        )
        .base("binary-basic"),
    );

    // x18: a frame that declares no decompressed size
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "layr-content-size-absent",
            "The LAYR frames are compressed without their content size. A writer MUST declare it (spec 4.9), because the descriptor's size_uncompressed is the container's length and the reader has nothing else to size the frame's output from.",
            "layr.content_size_present",
            frame_without_content_size(),
        ),
    );

    // x19: a frame whose declared size is not its output size
    let mut b = binary_basic.raw.clone();
    let off = layr_of(&binary_basic);
    let (at, width) = content_size_field(&b[off + 4..]);
    assert_eq!(width, 1, "this vector patches a one-byte content size");
    let declared = b[off + 4 + at];
    b[off + 4 + at] = declared + 1;
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "layr-frame-size-lie",
            "The first LAYR frame's header declares one byte more than the frame decompresses to, so its output cannot be allocated or checked against the declaration.",
            "layr.frame_decompressed_size",
            container::repack(&b, &binary_basic.layout),
        )
        .base("binary-basic"),
    );

    // x20: a frame that will not decompress at all
    let mut b = binary_basic.raw.clone();
    let block_header = off + 4 + 6;
    b[block_header] |= 0x06;
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "layr-frame-corrupt",
            "The first block header of the first LAYR frame is rewritten to the reserved block type 3, so the frame cannot be decompressed.",
            "layr.frame_decompressed_size",
            container::repack(&b, &binary_basic.layout),
        )
        .base("binary-basic"),
    );

    // x21: frames whose dictionary id is not the ZDIC chunk's
    let zdic = dictionary.layout.offset(b"ZDIC");
    let mut b = dictionary.raw.clone();
    let dict_id = container::read_u32(&b, zdic + 4);
    container::write_u32(&mut b, zdic + 4, dict_id + 1);
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "layr-dict-id-mismatch",
            "ZDIC.dict_id is rewritten while the frames keep the id of the dictionary they were compressed with, so every LAYR frame disagrees with the file's dictionary.",
            "layr.dict_id_match",
            container::repack(&b, &dictionary.layout),
        )
        .base("dict-multi-block"),
    );

    // x22: frames that name a dictionary the file does not carry
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "layr-dict-id-without-zdic",
            "The frames are compressed with a trained dictionary but the file carries no ZDIC chunk, so their dictionary ids name a dictionary no reader can find.",
            "layr.dict_id_absent",
            dictionary_without_zdic(),
        ),
    );

    // x23: sealed frames bound to a unit index that is not their chunk's
    let wrong_unit = vector::build_encrypted_vector(
        &VectorSpec {
            name: "x-unit-index",
            description: "source",
            display: (64, 48),
            layers: vector::repeated(4, &[(0, 300, 255)]),
            layers_per_chunk: 2,
            ..Default::default()
        },
        &CryptoSpec {
            cipher_id: "A256",
            mode: 1,
            bad_unit_index: true,
            ..Default::default()
        },
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "crypt-unit-index-binding",
            "Every sealed LAYR frame is bound to unit index 0 instead of the directory index of the chunk that carries it. Each frame is intact, but a reader that authenticates it under the chunk's own index must refuse the file - which is what stops a ciphertext from being swapped between two LAYR chunks, since with one unit per chunk an all-zero index would authenticate in either place.",
            "crypt.unit_index_binding",
            wrong_unit.raw,
        )
        .crypto(wrong_unit.meta["crypto"].clone()),
    );

    // x24: the walk reaches fewer layers than the header declares
    let mut b = multi.raw.clone();
    let layer_one = multi_ltbl + container::LTBL_HEADER_SIZE + 2 * container::LTBL_ENTRY_SIZE;
    container::write_u32(&mut b, layer_one + container::LTBL_ADDITIONAL_SECTORS, 1);
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "ltbl-layer-index-range",
            "Layer 1's entry claims one further entry, so the walk takes layer 1 and layer 2 for one layer and reaches layer 2 of a four-layer file; the entries no longer cover every layer the header declares. The merged layer also holds sector 0 twice, which is what the entries it swallowed carry.",
            "ltbl.layer_index_range",
            container::repack(&b, &multi.layout),
        )
        .base("multi-sector"),
    );

    // x25: a frame that declares far more output than its slices justify
    let bound = allocation_bound_source();
    let mut b = bound.raw.clone();
    let frame = layr_of(&bound) + 4;
    let (at, width) = content_size_field(&b[frame..]);
    assert_eq!(width, 4, "this vector patches a four-byte content size");
    b[frame + at..frame + at + width].copy_from_slice(&0x7FFF_FFFFu32.to_le_bytes());
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "layr-allocation-bound",
            "The file's only LAYR frame declares a decompressed size of 2147483647 bytes, some four thousand times what the slices pointing into it could hold, so a reader that sizes its buffer from the declaration allocates two gigabytes for a layer group of a 64 by 48 display.",
            "frame.allocation_bound",
            container::repack(&b, &bound.layout),
        ),
    );

    // x26: a ZDIC chunk no frame uses
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "presence-zdic-unused",
            "The file carries a ZDIC chunk while every LAYR frame declares no dictionary (dictionary id 0), so the dictionary is present but nothing in the file refers to it.",
            "presence.zdic",
            unused_dictionary(),
        ),
    );

    // x27: a sector list that names one sector twice
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "meta-sectors-shape",
            "META.sectors has two entries with sector_id 1, so the sector's timing is defined twice over.",
            "meta.sectors_shape",
            sectors_shape_vector(),
        ),
    );

    // x28: a sector naming a material the library does not have
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "meta-sector-material-index",
            "META.sectors[0].material_index is 3 while META.materials holds one entry, so the sector names a material that is not there.",
            "meta.sector_material_index",
            sector_material_vector(),
        ),
    );

    // pwm: a duty outside the fixed 0-255 range
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "meta-pwm-range",
            "META.light_pwm is 3000: the field is a duty over 0..=255, so this is a slicer that has written a percentage or a wider scale into it. A reader that clamps prints at a different power from one that uses the value as given, which is why the range is checked (spec 4.2).",
            "pwm.range",
            pwm_range_vector(),
        ),
    );

    // ltbl: two layer tables in one file
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "ltbl-two-chunks",
            "The file carries two LTBL chunks, identical in their bytes. Two layer tables can disagree about which chunk holds a layer's data and where its slice starts, and nothing in the file resolves the disagreement, so a file carries exactly one (spec 11.1).",
            "presence.ltbl",
            duplicate_ltbl_vector(),
        ),
    );

    // x29: merkle root does not match the leaf table
    let mut b = binary_basic.raw.clone();
    let lhas = binary_basic.layout.offset(b"LHAS");
    b[lhas + 6] ^= 0xFF;
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "merkle-root-mismatch",
            "One byte of merkle_root is flipped, so recomputation from layer_hashes disagrees.",
            "lhas.root_recompute",
            container::repack(&b, &binary_basic.layout),
        )
        .base("binary-basic"),
    );

    // x30: layer hash does not match the layer bytes (root recomputed to stay consistent)
    let mut b = binary_basic.raw.clone();
    let leaves_off = lhas + 38;
    let n_layers = container::read_u32(&b, lhas + 2) as usize;
    let mut leaves: Vec<[u8; 32]> = (0..n_layers)
        .map(|i| {
            b[leaves_off + 32 * i..leaves_off + 32 * (i + 1)]
                .try_into()
                .expect("a leaf")
        })
        .collect();
    leaves[0][0] ^= 0xFF;
    for (i, leaf) in leaves.iter().enumerate() {
        b[leaves_off + 32 * i..leaves_off + 32 * (i + 1)].copy_from_slice(leaf);
    }
    b[lhas + 6..lhas + 38].copy_from_slice(&crate::hash::merkle_root(&leaves));
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "layer-hash-mismatch",
            "Layer 0's stored leaf hash is altered and merkle_root recomputed to match, so only hashing the actual bytes catches it.",
            "lhas.leaf_match",
            container::repack(&b, &binary_basic.layout),
        )
        .strict_only()
        .base("binary-basic"),
    );

    // x31: the MULTI_SECTOR flag cleared in a file whose layers carry two sectors
    let mut b = multi.raw.clone();
    let flags = container::read_u32(&b, 20);
    container::write_u32(&mut b, 20, flags & !container::FLAG_MULTI_SECTOR);
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "multi-sector-flag-clear",
            "The file's layers carry two sectors but the header does not set MULTI_SECTOR, so a reader that trusts the flag prints one sector per layer and never notices the rest.",
            "head.multi_sector_flag",
            container::repack(&b, &multi.layout),
        )
        .base("multi-sector"),
    );

    // x32: the MULTI_SECTOR flag set in a file that carries one sector per layer
    let mut b = binary_basic.raw.clone();
    let flags = container::read_u32(&b, 20);
    container::write_u32(&mut b, 20, flags | container::FLAG_MULTI_SECTOR);
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "multi-sector-flag-set",
            "No layer of the file carries more than one sector, but the header sets MULTI_SECTOR, so the flag promises a structure the file does not have.",
            "head.multi_sector_flag",
            container::repack(&b, &binary_basic.layout),
        )
        .base("binary-basic"),
    );

    // x33: a HEAD longer than this revision's fields
    let padded_head = vector::build_vector(&VectorSpec {
        name: "x-head-padded",
        description: "source",
        display: (64, 48),
        layers: vector::repeated(4, &[(0, 255, 255)]),
        layers_per_chunk: 2,
        head_padding: 8,
        ..Default::default()
    });
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "head-frame-extra-bytes",
            "HEAD carries eight bytes past the fields this revision defines, which is the layout \
the chunk had while it still carried physical_width_px and physical_height_px. Section 11.2 makes \
the frame exact, so a reader must refuse it: parsing the prefix reports the build height as the \
layer count, and the layer count as the build width.",
            "head.frame",
            padded_head.raw,
        ),
    );

    // x34: corrupted trailer CRC (the only failure that is not repacked)
    let mut b = binary_basic.raw.clone();
    b[binary_basic.layout.trailer_offset + 4] ^= 0xFF;
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "trailer-crc-mismatch",
            "The trailer CRC-32C does not match the file bytes.",
            "trailer.crc32c",
            b,
        )
        .base("binary-basic"),
    );

    // x34: a fractional duration. Durations are exact whole milliseconds, so a
    // value with a fractional part is not a duration the format can carry; the
    // file is otherwise valid, so the type rule is the only thing wrong with it.
    let fractional = vector::build_vector(&VectorSpec {
        name: "x-meta-fractional",
        description: "source",
        display: (64, 48),
        layers: vector::repeated(4, &[(0, 255, 255)]),
        layers_per_chunk: 2,
        meta_extra: vec![("normal_exposure_ms", Value::from(2500.5))],
        ..Default::default()
    });
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "meta-exposure-fractional",
            "META carries normal_exposure_ms = 2500.5. Durations are exact whole \
milliseconds, so a fractional value is not a duration this format can express.",
            "meta.time_integer",
            fractional.raw,
        ),
    );

    // e01: the ENCRYPTED header flag with no AUTH chunk at all
    let mut b = binary_basic.raw.clone();
    let header_flags = container::read_u32(&b, 20);
    container::write_u32(&mut b, 20, header_flags | container::FLAG_ENCRYPTED);
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "encrypted-flag-without-auth",
            "The file header sets ENCRYPTED but there is no AUTH chunk, so no session key can ever be derived.",
            "presence.auth",
            container::repack(&b, &binary_basic.layout),
        )
        .base("binary-basic"),
    );

    // e02: an unrecognized cipher
    let auth = encrypted_password.layout.offset(b"AUTH");
    let mut b = encrypted_password.raw.clone();
    b[auth..auth + 4].copy_from_slice(b"XXXX");
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "auth-cipher-unknown",
            "AUTH.cipher_id is XXXX, which names no algorithm.",
            "auth.cipher_known",
            container::repack(&b, &encrypted_password.layout),
        )
        .base("encrypted-password")
        .crypto(encrypted_crypto.clone()),
    );

    // e03: neither wrapping mode declared
    let mut b = encrypted_password.raw.clone();
    container::write_u32(&mut b, auth + 8, 0);
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "crypt-mode-empty",
            "AUTH.mode is 0: neither a password nor a machine binding is declared, so the session key is unreachable.",
            "crypt.mode_empty",
            container::repack(&b, &encrypted_password.layout),
        )
        .base("encrypted-password")
        .crypto(json::merge(
            encrypted_crypto.clone(),
            &[
                ("mode", Value::from(0)),
                ("mode_names", Value::from(Vec::<Value>::new())),
            ],
        )),
    );

    // e04: Argon2id cost above the recommended ceiling. The section is coherent, so
    // only the cost rule can refuse it.
    let argon2_budget = vector::build_encrypted_vector(
        &VectorSpec {
            name: "x-argon2-budget",
            description: "source",
            display: (64, 48),
            layers: vector::repeated(4, &[(0, 300, 255)]),
            layers_per_chunk: 2,
            ..Default::default()
        },
        &CryptoSpec {
            argon2_params: (99, 8, 1),
            ..Default::default()
        },
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "crypt-argon2-budget",
            "The password section declares Argon2id iterations = 99, above the recommended ceiling of 10; it is otherwise coherent, so only the cost rule refuses it.",
            "crypt.argon2_budget",
            argon2_budget.raw,
        )
        .crypto(argon2_budget.meta["crypto"].clone()),
    );

    // e05: password section shorter than the fixed 65 bytes
    let password_short = vector::build_encrypted_vector(
        &VectorSpec {
            name: "x-password-short",
            description: "source",
            display: (64, 48),
            layers: vector::repeated(4, &[(0, 300, 255)]),
            layers_per_chunk: 2,
            ..Default::default()
        },
        &CryptoSpec {
            password_trim: 1,
            ..Default::default()
        },
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "crypt-password-len-short",
            "AUTH declares a 64-byte password section, one byte short of the fixed section size.",
            "crypt.password_section_len",
            password_short.raw,
        )
        .crypto(password_short.meta["crypto"].clone()),
    );

    // e06: machine mode with an empty machine section
    let machine_empty = vector::build_encrypted_vector(
        &VectorSpec {
            name: "x-machine-empty",
            description: "source",
            display: (64, 48),
            layers: vector::repeated(4, &[(0, 300, 255)]),
            layers_per_chunk: 2,
            ..Default::default()
        },
        &CryptoSpec {
            cipher_id: "C20P",
            mode: 2,
            ..Default::default()
        },
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "crypt-machine-len-empty",
            "AUTH.mode sets machine-binding but the machine section is empty: no recipient can ever unwrap the session key.",
            "crypt.machine_section_len",
            machine_empty.raw,
        )
        .crypto(machine_empty.meta["crypto"].clone()),
    );

    // e07: a content chunk whose descriptor says plaintext while the file is encrypted
    let b = patch_chunk_flags(
        &encrypted_password.raw,
        &encrypted_password.layout,
        b"ZDIC",
        0,
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "crypt-plaintext-content",
            "ZDIC's descriptor does not set the encrypted flag although the file is encrypted; its bytes are sealed regardless, so the flag is the only disagreement.",
            "crypt.chunk_flags",
            container::repack(&b, &encrypted_password.layout),
        )
        .base("encrypted-password")
        .crypto(encrypted_crypto.clone()),
    );

    // e08: a tampered ciphertext byte inside a sealed LAYR frame
    let mut b = encrypted_password.raw.clone();
    // Past the version field and the nonce, inside the sealed frame.
    b[layr_of(&encrypted_password) + 4 + 12 + 1] ^= 0xFF;
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "crypt-tag-corrupt",
            "One ciphertext byte of the first sealed LAYR frame is flipped, so its AEAD tag must fail; a reader must not decompress or parse a frame it cannot authenticate.",
            "crypt.tag_verify",
            container::repack(&b, &encrypted_password.layout),
        )
        .base("encrypted-password")
        .crypto(encrypted_crypto.clone()),
    );

    // ---------------- PROF / LROV / PREV invalid vectors ----------------
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "prof-type-unknown",
            "PROF.profile_type is \"resin\", which is not one of the three defined types.",
            "prof.profile_type",
            prof_vector(
                ProfSettings::default(),
                ProfOverrides {
                    profile_type: Some("resin"),
                    ..Default::default()
                },
            ),
        ),
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "prof-identity-empty",
            "PROF.profile_name is an empty string.",
            "prof.profile_identity",
            prof_vector(
                ProfSettings::default(),
                ProfOverrides {
                    profile_name: Some(""),
                    ..Default::default()
                },
            ),
        ),
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "prof-settings-exposure",
            "PROF settings carry a zero normal exposure.",
            "prof.settings_exposure",
            prof_vector(
                ProfSettings {
                    normal_exposure_ms: Some(0),
                    ..Default::default()
                },
                ProfOverrides::default(),
            ),
        ),
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "prof-settings-layer-height",
            "PROF settings carry a zero layer height.",
            "prof.settings_layer_height",
            prof_vector(
                ProfSettings {
                    layer_height_um: Some(0),
                    ..Default::default()
                },
                ProfOverrides::default(),
            ),
        ),
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "prof-cure-curve",
            "PROF cure curve has dp_um = 0.0, which no resin can have.",
            "prof.cure_curve",
            prof_vector(
                ProfSettings {
                    cure_curve: Some(obj!["dp_um" => 0, "ec_mj_cm2" => 7.5, "e0_mj_cm2" => 3.0]),
                    ..Default::default()
                },
                ProfOverrides::default(),
            ),
        ),
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "prof-uuid-malformed",
            "PROF.profile_uuid is not a UUID.",
            "prof.profile_uuid",
            prof_vector(
                ProfSettings::default(),
                ProfOverrides {
                    profile_uuid: Some("not-a-uuid"),
                    ..Default::default()
                },
            ),
        ),
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "prof-materials-shape",
            "PROF.materials is an empty array, which the META.materials shape rules forbid.",
            "prof.materials_shape",
            prof_vector(
                ProfSettings::default(),
                ProfOverrides {
                    materials: Some(Value::from(Vec::<Value>::new())),
                    ..Default::default()
                },
            ),
        ),
    );

    let preview = vector::build_vector(&VectorSpec {
        name: "x-prev",
        description: "source",
        display: (64, 48),
        layers: vector::repeated(4, &[(0, 90, 255)]),
        layers_per_chunk: 2,
        prevs: vec![(png::preview(24, 18, [200, 200, 200]), 1, false)],
        ..Default::default()
    });
    let prev_off = preview.layout.offset(b"PREV");
    let b = patch_chunk_flags(&preview.raw, &preview.layout, b"PREV", 0x21);
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "prev-flags",
            "A PREV chunk sets reserved flag bit 5 alongside role 1; only bits 0-3 carry the role.",
            "prev.flags",
            container::repack(&b, &preview.layout),
        ),
    );

    let mut b = preview.raw.clone();
    b[prev_off..prev_off + 4].copy_from_slice(b"NOTP");
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "prev-not-png",
            "A PREV payload does not begin with the PNG signature. A loose reader ignores previews and must still accept the file; a strict validator rejects it.",
            "prev.png_signature",
            container::repack(&b, &preview.layout),
        )
        .strict_only(),
    );

    // a VOXL payload that is neither the V2 magic nor a V1 JSON document
    let not_voxl = vector::build_vector(&VectorSpec {
        name: "x-voxl",
        description: "source",
        display: (64, 48),
        layers: vector::repeated(4, &[(0, 70, 255)]),
        layers_per_chunk: 2,
        voxl: Some(b"[{\"magic\": \"VOXL\", \"version\": 1}]".to_vec()),
        ..Default::default()
    });
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "voxl-not-voxl",
            "The embedded scene is a JSON array rather than a VOXL document: the payload begins with neither the V2 magic nor the V1 document marker. A loose reader never looks inside the chunk and must still accept the file; a strict validator rejects it.",
            "voxl.signature",
            not_voxl.raw,
        )
        .strict_only(),
    );

    let extd_critical = extd_vector(&[Extd {
        ext_type: b"DRNF",
        ext_data: b"\x00",
        vendor_id: 0x1234,
        critical: true,
        ..Default::default()
    }]);
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "extd-critical",
            "An extension sets the critical bit, so a reader that does not implement it must refuse the file rather than print an approximation.",
            "extd.critical",
            extd_critical,
        ),
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "extd-truncated",
            "An EXTD payload is four bytes, too short to carry ext_version and ext_type.",
            "extd.frame",
            extd_vector(&[Extd {
                ext_type: b"",
                ext_data: b"",
                ..Default::default()
            }]),
        ),
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "extd-reserved-flags",
            "An EXTD chunk sets reserved flag bit 0, which must be 0.",
            "extd.flags",
            extd_vector(&[Extd {
                ext_type: b"CMLT",
                ext_data: b"x",
                flags_extra: 0x01,
                ..Default::default()
            }]),
        ),
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "extd-type-nonascii",
            "An EXTD ext_type is four non-ASCII bytes, so no reader can name the extension.",
            "extd.ext_type",
            extd_vector(&[Extd {
                ext_type: b"\x80\x81\x82\x83",
                ext_data: b"x",
                ..Default::default()
            }]),
        ),
    );

    // presence.* duplicate single-instance chunks
    let dup_prof = vector::build_vector(&VectorSpec {
        name: "x-dup-prof",
        description: "source",
        display: (64, 48),
        layers: vector::repeated(4, &[(0, 90, 255)]),
        layers_per_chunk: 2,
        prof: Some(payload::prof(
            ProfSettings::default(),
            ProfOverrides::default(),
        )),
        duplicate_prof: true,
        ..Default::default()
    })
    .raw;
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "presence-prof-duplicate",
            "The file carries two PROF chunks, while the profile chunk is a singleton.",
            "presence.prof",
            dup_prof,
        ),
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "presence-lhas-duplicate",
            "The file carries two LHAS chunks, while the hash tree chunk is a singleton.",
            "presence.lhas",
            vector::build_vector(&VectorSpec {
                name: "x-dup-lhas",
                description: "source",
                display: (64, 48),
                layers: vector::repeated(4, &[(0, 90, 255)]),
                layers_per_chunk: 2,
                duplicate_lhas: true,
                ..Default::default()
            })
            .raw,
        ),
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "presence-voxl-duplicate",
            "The file carries two VOXL chunks, while the embedded scene chunk is a singleton.",
            "presence.voxl",
            vector::build_vector(&VectorSpec {
                name: "x-dup-voxl",
                description: "source",
                display: (64, 48),
                layers: vector::repeated(4, &[(0, 90, 255)]),
                layers_per_chunk: 2,
                voxl: Some(payload::voxl()),
                duplicate_voxl: true,
                ..Default::default()
            })
            .raw,
        ),
    );

    // V1.1 tilt, printer and smart-kinematics checks.
    let marker = tilt_marker();
    let mut amount_extra = tilt_meta_extra();
    amount_extra.retain(|(key, _)| *key != "tilt_amount_pct");
    amount_extra.push(("tilt_amount_pct", Value::from(101)));
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "tilt-amount-range",
            "META.tilt_amount_pct is 101, outside the integer percentage range 0..=100.",
            "tilt.amount_range",
            tilt_source(amount_extra, Vec::new(), vec![marker.clone()]).raw,
        ),
    );

    let mut speed_extra = tilt_meta_extra();
    speed_extra.retain(|(key, _)| *key != "tilt_down_speed_deg_min");
    speed_extra.push(("tilt_down_speed_deg_min", Value::from(300.5)));
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "tilt-speed-integer",
            "META.tilt_down_speed_deg_min is 300.5, not a whole number of degrees per minute.",
            "tilt.speed_integer",
            tilt_source(speed_extra, Vec::new(), vec![marker.clone()]).raw,
        ),
    );

    let mut capability_extra = tilt_meta_extra();
    capability_extra.retain(|(key, _)| *key != "printer");
    capability_extra.push(("printer", obj!["uses_tilting_vat" => false]));
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "tilt-capability-flag",
            "META carries active tilt fields while printer.uses_tilting_vat is false.",
            "tilt.capability_flag",
            tilt_source(capability_extra, Vec::new(), vec![marker.clone()]).raw,
        ),
    );

    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "tilt-lrov-capability",
            "An LROV override activates tilt while META.printer.uses_tilting_vat is false.",
            "tilt.capability_flag",
            tilt_source(
                vec![("printer", obj!["uses_tilting_vat" => false])],
                vec![Override {
                    layer: 2,
                    sector_id: 0,
                    fields: vec![
                        ("tilt_down_speed_deg_min", Value::from(300)),
                        ("tilt_up_speed_deg_min", Value::from(600)),
                        ("tilt_amount_pct", Value::from(100)),
                    ],
                }],
                vec![marker.clone()],
            )
            .raw,
        ),
    );

    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "printer-tilt-flag",
            "META.printer.uses_tilting_vat is a string rather than a JSON boolean.",
            "printer.tilt_flag",
            tilt_source(
                vec![("printer", obj!["uses_tilting_vat" => "yes"])],
                Vec::new(),
                Vec::new(),
            )
            .raw,
        ),
    );

    let prof_tilt_flag = vector::build_vector(&VectorSpec {
        name: "x-prof-tilt-flag",
        description: "source",
        display: (64, 48),
        layers: vector::repeated(4, &[(0, 200, 255)]),
        layers_per_chunk: 2,
        prof: Some(payload::prof_with(
            ProfSettings::default(),
            ProfOverrides::default(),
            &[("tilt_amount_pct", Value::from(100))],
            &[("printer", obj!["uses_tilting_vat" => false])],
        )),
        ..Default::default()
    })
    .raw;
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "prof-tilt-flag",
            "PROF.settings carries a non-zero tilt value while PROF.printer.uses_tilting_vat is false.",
            "printer.tilt_flag",
            prof_tilt_flag,
        ),
    );

    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "meta-smart-kinematics",
            "META.smart_kinematics is the integer 1 rather than a JSON boolean.",
            "meta.smart_kinematics",
            tilt_source(
                vec![("smart_kinematics", Value::from(1))],
                Vec::new(),
                Vec::new(),
            )
            .raw,
        ),
    );

    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "meta-simultaneous-tilt-lift",
            "META.simultaneous_tilt_lift is the integer 1 rather than a JSON boolean.",
            "meta.simultaneous_tilt_lift",
            plain_meta_file(vec![("simultaneous_tilt_lift", Value::from(1))], vec![]),
        ),
    );

    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "extd-tilt-missing",
            "The file performs a vat tilt cycle but carries no critical ORA TILT marker.",
            "extd.tilt_presence",
            tilt_source(tilt_meta_extra(), Vec::new(), Vec::new()).raw,
        ),
    );

    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "extd-tilt-extra",
            "The file carries a critical ORA TILT marker although no layer performs a tilt cycle.",
            "extd.tilt_presence",
            tilt_source(Vec::new(), Vec::new(), vec![marker.clone()]).raw,
        ),
    );

    let (bad_marker_payload, bad_marker_flags) = payload::extd(Extd {
        ext_type: b"TILT",
        ext_data: b"",
        ext_version: 2,
        vendor_id: 0,
        critical: true,
        flags_extra: 0,
    });
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "extd-tilt-marker",
            "The ORA TILT marker declares ext_version 2 instead of 1.",
            "extd.tilt_marker",
            tilt_source(
                tilt_meta_extra(),
                Vec::new(),
                vec![(bad_marker_payload, bad_marker_flags)],
            )
            .raw,
        ),
    );

    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "extd-tilt-duplicate",
            "The file carries two ORA TILT markers, while at most one is allowed.",
            "extd.tilt_marker",
            tilt_source(tilt_meta_extra(), Vec::new(), vec![marker.clone(), marker]).raw,
        ),
    );

    // ---------------- remaining checks of §11 ----------------

    // File framing and directory.
    let mut b = binary_basic.raw.clone();
    let tail = b.len() - 8;
    b[tail..tail + 4].copy_from_slice(b"XXXX");
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "trailer-magic",
            "The trailer's magic is XXXX rather than LEND.",
            "trailer.magic",
            b,
        )
        .base("binary-basic"),
    );

    let mut b = binary_basic.raw.clone();
    b[0..4].copy_from_slice(b"XXXX");
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "header-magic",
            "The file header does not begin with the LUMN magic.",
            "header.magic",
            container::repack(&b, &binary_basic.layout),
        )
        .base("binary-basic"),
    );

    let mut b = binary_basic.raw.clone();
    container::write_u32(&mut b, 4, 2);
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "header-version",
            "The file header declares container version 2.",
            "header.version",
            container::repack(&b, &binary_basic.layout),
        )
        .base("binary-basic"),
    );

    let mut b = binary_basic.raw.clone();
    let file_len = b.len() as u64;
    container::write_u64(&mut b, 8, file_len);
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "header-dir-offset",
            "The directory offset points at the end of the file.",
            "header.dir_offset",
            container::repack(&b, &binary_basic.layout),
        )
        .base("binary-basic"),
    );

    let mut b = binary_basic.raw.clone();
    let flags = container::read_u32(&b, 20);
    container::write_u32(&mut b, 20, flags | 1);
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "header-flags-reserved",
            "The file header sets reserved flag bit 0.",
            "header.flags_reserved",
            container::repack(&b, &binary_basic.layout),
        )
        .base("binary-basic"),
    );

    let mut b = binary_basic.raw.clone();
    let total = container::read_u64(&b, 24);
    container::write_u64(&mut b, 24, total + 1);
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "header-total-uncompressed-size",
            "The header's total uncompressed size is one byte more than the entries sum to.",
            "header.total_uncompressed_size",
            container::repack(&b, &binary_basic.layout),
        )
        .base("binary-basic"),
    );

    let mut b = binary_basic.raw.clone();
    let second_offset = descriptor_field_offset(&binary_basic.layout, 1, 4);
    container::write_u64(&mut b, second_offset, 32);
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "dir-overlap",
            "The second chunk's descriptor points at offset 32, overlapping the HEAD chunk.",
            "dir.overlap",
            container::repack(&b, &binary_basic.layout),
        )
        .base("binary-basic"),
    );

    let mut b = binary_basic.raw.clone();
    let last = binary_basic.layout.entries.len() - 1;
    let last_offset = descriptor_field_offset(&binary_basic.layout, last, 4);
    let file_len = b.len() as u64;
    container::write_u64(&mut b, last_offset, file_len);
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "dir-chunk-extent",
            "The last chunk's descriptor places its payload past the end of the file.",
            "dir.chunk_extent",
            container::repack(&b, &binary_basic.layout),
        )
        .base("binary-basic"),
    );

    let mut b = binary_basic.raw.clone();
    let d = binary_basic.layout.dir_offset;
    let first = b[d..d + 32].to_vec();
    let second = b[d + 32..d + 64].to_vec();
    b[d..d + 32].copy_from_slice(&second);
    b[d + 32..d + 64].copy_from_slice(&first);
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "dir-head-first",
            "The HEAD chunk is not the first descriptor in the directory.",
            "dir.head_first",
            container::repack(&b, &binary_basic.layout),
        )
        .base("binary-basic"),
    );

    let mut b = binary_basic.raw.clone();
    let d = binary_basic.layout.dir_offset;
    b[d..d + 4].copy_from_slice(b"HEDX");
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "presence-head",
            "The file carries no HEAD chunk; its first descriptor names HEDX.",
            "presence.head",
            container::repack(&b, &binary_basic.layout),
        )
        .base("binary-basic"),
    );

    let mut b = binary_basic.raw.clone();
    let idx = descriptor_index(&binary_basic, b"META", 0);
    let type_off = descriptor_field_offset(&binary_basic.layout, idx, 0);
    b[type_off..type_off + 4].copy_from_slice(b"METX");
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "presence-meta",
            "The file carries no META chunk.",
            "presence.meta",
            container::repack(&b, &binary_basic.layout),
        )
        .base("binary-basic"),
    );

    let mut b = binary_basic.raw.clone();
    let layr_indices: Vec<usize> = binary_basic
        .layout
        .entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.ctype == *b"LAYR")
        .map(|(index, _)| index)
        .collect();
    for index in layr_indices {
        let off = descriptor_field_offset(&binary_basic.layout, index, 0);
        b[off..off + 4].copy_from_slice(b"LAYX");
    }
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "presence-layr",
            "The file carries no LAYR chunk.",
            "presence.layr",
            container::repack(&b, &binary_basic.layout),
        )
        .base("binary-basic"),
    );

    let mut b = binary_basic.raw.clone();
    let head_off = binary_basic.layout.offset(b"HEAD");
    container::write_u32(&mut b, head_off, 2);
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "head-version",
            "HEAD.head_version is 2, which no reader implements.",
            "head.version",
            container::repack(&b, &binary_basic.layout),
        )
        .base("binary-basic"),
    );

    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "head-total-layers",
            "HEAD declares zero total layers.",
            "head.total_layers",
            patch_head_u32(&binary_basic, 6, 0),
        )
        .base("binary-basic"),
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "head-layer-height",
            "HEAD.layer_height_um is zero.",
            "head.layer_height",
            patch_head_u32(&binary_basic, 5, 0),
        )
        .base("binary-basic"),
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "head-build-dims",
            "HEAD.build_height_um is zero.",
            "head.build_dims",
            patch_head_u32(&binary_basic, 4, 0),
        )
        .base("binary-basic"),
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "head-display-pixels",
            "HEAD.display_width_px is zero.",
            "head.display_pixels",
            patch_head_u32(&binary_basic, 0, 0),
        )
        .base("binary-basic"),
    );

    // META JSON and semantic checks.
    let bad_meta = vector::build_vector(&VectorSpec {
        name: "x-meta-json",
        description: "source",
        display: (64, 48),
        layers: vector::repeated(4, &[(0, 100, 255)]),
        layers_per_chunk: 2,
        meta_payload: Some(b"not json".to_vec()),
        ..Default::default()
    })
    .raw;
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "meta-json",
            "The META payload is not JSON.",
            "meta.json",
            bad_meta,
        ),
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "meta-version",
            "META.meta_version is 2, which no reader implements.",
            "meta.version",
            plain_meta_file(vec![("meta_version", Value::from(2))], vec![]),
        ),
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "meta-required-fields",
            "META omits the required normal_exposure_ms field.",
            "meta.required_fields",
            plain_meta_file(vec![], vec!["normal_exposure_ms"]),
        ),
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "meta-exposure",
            "META.normal_exposure_ms is zero.",
            "meta.exposure",
            plain_meta_file(vec![("normal_exposure_ms", Value::from(0))], vec![]),
        ),
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "meta-layer-height",
            "META.layer_height_um is zero.",
            "meta.layer_height",
            plain_meta_file(vec![("layer_height_um", Value::from(0))], vec![]),
        ),
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "meta-materials-shape",
            "META.materials is an empty array.",
            "meta.materials_shape",
            plain_meta_file(vec![("materials", Value::Array(Vec::new()))], vec![]),
        ),
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "meta-cure-curve",
            "META.cure_curve.dp_um is zero.",
            "meta.cure_curve",
            plain_meta_file(
                vec![(
                    "cure_curve",
                    obj!["dp_um" => 0, "ec_mj_cm2" => 7.5, "e0_mj_cm2" => 3.0],
                )],
                vec![],
            ),
        ),
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "meta-temperature-range",
            "META.chamber_temperature_c is 121.0 degrees Celsius, outside 0..=120.",
            "meta.temperature_range",
            plain_meta_file(vec![("chamber_temperature_c", Value::from(121.0))], vec![]),
        ),
    );

    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "meta-heat-soak-fractional",
            "META.vat_heat_soak_wait_ms is 120000.5, not a whole number of milliseconds.",
            "meta.time_integer",
            plain_meta_file(
                vec![("vat_heat_soak_wait_ms", Value::from(120000.5))],
                vec![],
            ),
        ),
    );

    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "prof-settings-time-integer",
            "PROF.settings.wait_time_before_cure_ms is 500.5, not a whole number of milliseconds.",
            "prof.settings_time_integer",
            prof_settings_file(&[("wait_time_before_cure_ms", Value::from(500.5))]),
        ),
    );

    // LTBL, LHAS and ZDIC headers.
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "ltbl-version",
            "LTBL.table_version is 2, which no reader implements.",
            "ltbl.version",
            patch_payload(
                &binary_basic.raw,
                &binary_basic.layout,
                b"LTBL",
                0,
                &2u32.to_le_bytes(),
            ),
        )
        .base("binary-basic"),
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "ltbl-entry-size",
            "LTBL.entry_size is 27, below the 28-byte v1 entry.",
            "ltbl.entry_size",
            patch_payload(
                &binary_basic.raw,
                &binary_basic.layout,
                b"LTBL",
                8,
                &27u32.to_le_bytes(),
            ),
        )
        .base("binary-basic"),
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "ltbl-layer-count",
            "LTBL describes six layers while HEAD declares five.",
            "ltbl.layer_count",
            patch_head_u32(&binary_basic, 6, 5),
        )
        .base("binary-basic"),
    );

    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "zdic-version",
            "ZDIC.zdic_version is 2, which no reader implements.",
            "zdic.version",
            patch_payload(
                &dictionary.raw,
                &dictionary.layout,
                b"ZDIC",
                0,
                &2u32.to_le_bytes(),
            ),
        )
        .base("dict-multi-block"),
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "zdic-dict-size",
            "ZDIC.dict_size is 112641 bytes, above zstd's 112640-byte maximum.",
            "zdic.dict_size",
            patch_payload(
                &dictionary.raw,
                &dictionary.layout,
                b"ZDIC",
                8,
                &112_641u32.to_le_bytes(),
            ),
        )
        .base("dict-multi-block"),
    );
    let duplicate_zdic = vector::build_vector(&VectorSpec {
        name: "x-duplicate-zdic",
        description: "source",
        display: (256, 192),
        layers: vector::sparse_layers(16, 256 * 192),
        layers_per_chunk: 8,
        use_dict: true,
        dict_samples_bytes: 1024,
        duplicate_zdic: true,
        ..Default::default()
    });
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "zdic-single",
            "The file carries two ZDIC chunks.",
            "zdic.single",
            duplicate_zdic.raw,
        ),
    );

    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "lhas-frame",
            "LHAS declares seven leaves while the payload holds six.",
            "lhas.frame",
            patch_payload(
                &binary_basic.raw,
                &binary_basic.layout,
                b"LHAS",
                2,
                &7u32.to_le_bytes(),
            ),
        )
        .base("binary-basic"),
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "lhas-hash-algorithm",
            "LHAS.hash_algorithm is 2 rather than SHA-256 (0x01).",
            "lhas.hash_algorithm",
            patch_payload(&binary_basic.raw, &binary_basic.layout, b"LHAS", 0, &[2u8]),
        )
        .base("binary-basic"),
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "lhas-layer-count",
            "LHAS declares five layers while HEAD declares six.",
            "lhas.layer_count",
            patch_payload(
                &binary_basic.raw,
                &binary_basic.layout,
                b"LHAS",
                2,
                &5u32.to_le_bytes(),
            ),
        )
        .base("binary-basic"),
    );

    let auth_off = encrypted_password.layout.offset(b"AUTH");
    let mut b = encrypted_password.raw.clone();
    container::write_u32(&mut b, auth_off + 4, 2);
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "auth-version",
            "AUTH.auth_version is 2, which no reader implements.",
            "auth.version",
            container::repack(&b, &encrypted_password.layout),
        )
        .base("encrypted-password")
        .crypto(encrypted_crypto.clone()),
    );
    let mut b = encrypted_password.raw.clone();
    container::write_u32(&mut b, auth_off + 12, u32::MAX);
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "auth-frame",
            "AUTH declares a four-gigabyte password section while the chunk carries far less.",
            "auth.frame",
            container::repack(&b, &encrypted_password.layout),
        )
        .base("encrypted-password")
        .crypto(encrypted_crypto.clone()),
    );

    // REE decoding and canonical-form checks.
    let tag_stream = vec![0x04u8];
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "ree-tag",
            "Layer 0 carries unknown encoding tag 0x04.",
            "ree.tag",
            slice_file(&tag_stream),
        ),
    );

    let varint_stream = vec![ree::TAG_BINARY, 0xFF, 0x80];
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "ree-varint",
            "Layer 0's binary stream ends inside the run_count varint.",
            "ree.varint",
            slice_file(&varint_stream),
        ),
    );

    let short_stream = vec![ree::TAG_BINARY];
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "ree-data-size",
            "Layer 0's stored stream is a tag byte with no body, so its slice is shorter than the stream it starts.",
            "ree.data_size",
            slice_file(&short_stream),
        ),
    );

    let mut first_value_stream = vec![ree::TAG_BINARY, 0x7F];
    first_value_stream.extend(ree::varint(1));
    first_value_stream.extend(ree::enc_planes(&[]));
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "ree-first-value",
            "Binary REE layer 0 carries first_value 0x7F, neither 0x00 nor 0xFF.",
            "ree.first_value",
            slice_file(&first_value_stream),
        ),
    );

    let mut planes_stream = vec![ree::TAG_BINARY, 0xFF];
    planes_stream.extend(ree::varint(1));
    planes_stream.extend([0x00, 0x01, 0x00, 0x00, 0x41]);
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "ree-planes",
            "Binary REE layer 0 has plane 1 non-empty while plane 0 is empty.",
            "ree.planes",
            slice_file(&planes_stream),
        )
        .strict_only(),
    );

    let mut run_lengths_stream = vec![ree::TAG_BINARY, 0xFF];
    run_lengths_stream.extend(ree::varint(2));
    run_lengths_stream.extend(ree::enc_planes(&[0]));
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "ree-run-lengths",
            "Binary REE layer 0 stores a zero-length run.",
            "ree.run_lengths",
            slice_file(&run_lengths_stream),
        )
        .strict_only(),
    );

    let mut grayscale_runs_stream = vec![ree::TAG_GRAYSCALE];
    grayscale_runs_stream.extend(ree::varint(2));
    grayscale_runs_stream.extend([100u8, 100u8]);
    grayscale_runs_stream.extend(ree::enc_planes(&[4]));
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "ree-grayscale-runs",
            "Grayscale REE layer 0 repeats value 0x64 in adjacent runs.",
            "ree.grayscale_runs",
            slice_file(&grayscale_runs_stream),
        )
        .strict_only(),
    );

    let mut grayscale_binary_stream = vec![ree::TAG_GRAYSCALE];
    grayscale_binary_stream.extend(ree::varint(2));
    grayscale_binary_stream.extend([0xFFu8, 0x00u8]);
    grayscale_binary_stream.extend(ree::enc_planes(&[4]));
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "ree-grayscale-all-binary",
            "Grayscale REE layer 0 holds only 0x00/0xFF pixels, where tag 0x00 is required.",
            "ree.grayscale_all_binary",
            slice_file(&grayscale_binary_stream),
        )
        .strict_only(),
    );

    let mut split_threshold_stream = vec![ree::TAG_SPLIT, 0xFF];
    split_threshold_stream.extend(ree::varint(1));
    split_threshold_stream.extend(ree::enc_planes(&[]));
    split_threshold_stream.extend(ree::varint(1));
    split_threshold_stream.extend(ree::enc_planes(&[0]));
    split_threshold_stream.push(0x10);
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "ree-split-threshold",
            "Split REE layer 0 carries overlay value 0x10 over an 0xFF core, so it thresholds to the other binary value.",
            "ree.split_threshold",
            slice_file(&split_threshold_stream),
        )
        .strict_only(),
    );

    let mut split_positions_stream = vec![ree::TAG_SPLIT, 0xFF];
    split_positions_stream.extend(ree::varint(1));
    split_positions_stream.extend(ree::enc_planes(&[]));
    split_positions_stream.extend(ree::varint(2));
    split_positions_stream.extend(ree::enc_planes(&[0, 0]));
    split_positions_stream.extend([0x10u8, 0x20u8]);
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "ree-split-positions",
            "Split REE layer 0's two overlay positions repeat the same pixel.",
            "ree.split_positions",
            slice_file(&split_positions_stream),
        ),
    );

    let mut end_positions_stream = vec![ree::TAG_BINARY, 0xFF];
    end_positions_stream.extend(ree::varint(2));
    end_positions_stream.extend(ree::enc_planes(&[3073]));
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "ree-end-positions",
            "Binary REE layer 0's first stored run ends 3073 pixels into a 3072-pixel layer.",
            "ree.end_positions",
            slice_file(&end_positions_stream),
        ),
    );

    let trailing_stream = vec![ree::TAG_BINARY, 0xFF, 0x01, 0x00, 0x00, 0x00, 0x00, 0xAA];
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "ree-no-trailing-bytes",
            "Layer 0's binary stream is followed by one unreferenced byte inside its stored slice.",
            "ree.no_trailing_bytes",
            slice_file(&trailing_stream),
        ),
    );

    let overlapping_sectors = vector::build_vector(&VectorSpec {
        name: "x-sector-partition",
        description: "source",
        display: (64, 48),
        layers: vec![vec![vec![(0, 100, 255)], vec![(50, 150, 255)]]],
        layers_per_chunk: 1,
        meta_extra: vec![("materials", standard_grey_material())],
        ..Default::default()
    });
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "sector-partition",
            "Layer 0's two sector masks expose overlapping pixels 50..100.",
            "sector.partition",
            overlapping_sectors.raw,
        )
        .strict_only(),
    );

    // Key recovery and its credential-specific failures.
    let mut b = encrypted_password.raw.clone();
    let auth_payload = encrypted_password.layout.offset(b"AUTH");
    b[auth_payload + 45] ^= 0x01;
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "crypt-key-unwrap",
            "The password section's wrapped session key is altered by one bit, so AES-256-KW unwrap fails under the correct password.",
            "crypt.key_unwrap",
            container::repack(&b, &encrypted_password.layout),
        )
        .base("encrypted-password")
        .crypto(encrypted_crypto.clone()),
    );

    let no_key = vector::build_encrypted_vector(
        &VectorSpec {
            name: "x-no-key",
            description: "source",
            display: (64, 48),
            layers: vector::repeated(4, &[(0, 100, 255)]),
            layers_per_chunk: 2,
            ..Default::default()
        },
        &CryptoSpec {
            cipher_id: "C20P",
            mode: 2,
            machine_roles: &[Role::Foreign],
            publish_local_key: true,
            ..Default::default()
        },
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "crypt-no-key",
            "The machine section carries only a foreign recipient entry, so this machine's key matches no entry.",
            "crypt.no_key",
            no_key.raw,
        )
        .crypto(no_key.meta["crypto"].clone()),
    );

    let low_order = vector::build_encrypted_vector(
        &VectorSpec {
            name: "x-low-order",
            description: "source",
            display: (64, 48),
            layers: vector::repeated(4, &[(0, 100, 255)]),
            layers_per_chunk: 2,
            ..Default::default()
        },
        &CryptoSpec {
            cipher_id: "C20P",
            mode: 2,
            machine_roles: &[Role::Decoy],
            publish_local_key: true,
            ..Default::default()
        },
    );
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "crypt-low-order-point",
            "The only entry matching this machine's fingerprint uses a low-order ephemeral key, so every matching exchange yields the all-zero shared secret.",
            "crypt.low_order_point",
            low_order.raw,
        )
        .crypto(low_order.meta["crypto"].clone()),
    );

    // a chunk that claims to be sealed in a file that carries no AUTH at all
    let b = patch_chunk_flags(&binary_basic.raw, &binary_basic.layout, b"META", 0x10);
    emit(
        &invalid_dir,
        &mut manifest_invalid,
        Invalid::new(
            "sealed-without-auth",
            "META's descriptor sets the encrypted bit while the file header does not, so the file carries no AUTH chunk and no key could open it.",
            "crypt.chunk_flags",
            container::repack(&b, &binary_basic.layout),
        )
        .base("binary-basic"),
    );

    // The corpus is exactly what the manifest lists.
    let expected: BTreeSet<PathBuf> = manifest_valid
        .iter()
        .chain(manifest_invalid.iter())
        .map(|record| root.join(record["file"].as_str().expect("a file name")))
        .collect();
    let mut removed = 0;
    prune(&valid_dir, &expected, &mut removed);
    prune(&invalid_dir, &expected, &mut removed);
    if removed > 0 {
        println!("\n{removed} stale vectors removed");
    }

    let (valid_count, invalid_count) = (manifest_valid.len(), manifest_invalid.len());
    let manifest = obj![
        "generator" => obj![
            "format_revision" => FORMAT_REVISION,
            "note" => NOTE,
            "zstd_layer_level" => ZSTD_LAYER_LEVEL,
            "zstd_small_level" => ZSTD_SMALL_LEVEL,
            "zstd_version" => zstd::zstd_safe::version_string(),
        ],
        "invalid" => manifest_invalid,
        "valid" => manifest_valid,
    ];
    let mut bytes = json::dumps(&manifest);
    bytes.push(b'\n');
    fs::write(root.join("manifest.json"), bytes).expect("manifest");

    println!("\nmanifest.json: {valid_count} valid, {invalid_count} invalid");
    0
}

/// Remove every `.lumen` file the corpus no longer lists.
///
/// A revision that retires a vector must retire its file too: a stale one is not
/// small noise, it is a file written to the previous layout sitting in the
/// directory a validator sweeps, so it fails as if it were a current vector.
fn prune(dir: &Path, written: &BTreeSet<PathBuf>, removed: &mut usize) {
    for entry in fs::read_dir(dir).expect("vector directory") {
        let path = entry.expect("a directory entry").path();
        if path.extension().is_some_and(|ext| ext == "lumen") && !written.contains(&path) {
            fs::remove_file(&path).expect("stale vector");
            println!("removed stale {}", path.display());
            *removed += 1;
        }
    }
}

// --------------------------------------------------------------------------
// valid vectors
// --------------------------------------------------------------------------

/// The eighteen valid vectors, in the order the manifest lists them.
pub fn valid_vectors() -> Vec<Built> {
    vec![
        binary_basic(),
        ree_degenerate_arrays(),
        attached_ree(),
        attached_degenerate(),
        dict_multi_block(),
        multi_sector(),
        sector_blend_ranges(),
        encrypted_password(),
        encrypted_machine(),
        encrypted_both(),
        print_profile(),
        layer_overrides(),
        lrov_per_pair(),
        previews(),
        embedded_scene(),
        extensions(),
        tilting_vat(),
        tilting_vat_idle(),
    ]
}

/// 6 layers, three REE forms, no dictionary, three LAYR chunks.
fn binary_basic() -> Built {
    let layers: Vec<vector::Layer> = vec![
        vec![vec![(0, 0, 0)]], // all black -> empty form
        vec![vec![(100, 300, 255)]],
        vec![vec![(50, 60, 255), (100, 110, 255)]],
        vec![vec![(100, 120, 128), (220, 320, 255)]], // grayscale
        vec![vec![(100, 130, 200), (150, 200, 255)]], // split (prefer_split)
        vec![vec![(3000, 3072, 255)]],
    ];
    vector::build_vector(&VectorSpec {
        name: "binary-basic",
        description: "Six layers over one sector covering the empty-layer form, binary REE, grayscale REE and split REE, in three LAYR chunks of two layers each with no dictionary, over a bottom range whose motion, wait and PWM values differ from the normal ones: the bottom layers take the bottom-prefixed values verbatim, the transition layer blends them, and light_pwm switches to the normal value at the first non-bottom layer instead of blending.",
        features: &[
            "empty-layer",
            "binary-ree",
            "grayscale-ree",
            "split-ree",
            "multi-chunk",
            "no-dictionary",
        ],
        display: (64, 48),
        layers,
        layers_per_chunk: 2,
        split_layers: vec![4],
        meta_extra: vec![
            ("bottom_lift_slow_distance_um", Value::from(7000)),
            ("bottom_lift_slow_speed_um_min", Value::from(40000)),
            ("bottom_wait_time_before_cure_ms", Value::from(1200)),
            ("bottom_wait_time_after_lift_ms", Value::from(333)),
            ("bottom_light_pwm", Value::from(200)),
        ],
        ..Default::default()
    })
}

/// 4 layers whose run-length arrays hold no varints, no dictionary, two chunks.
fn ree_degenerate_arrays() -> Built {
    // 64 x 48 over one sector: 3 072 pixels per layer.
    let layers: Vec<vector::Layer> = vec![
        // One run of 0xFF: tag 0x00, run_count 1, no stored length.
        vec![vec![(0, 3072, 255)]],
        // One run of 0x80: tag 0x01, run_count 1, one value, no stored length.
        vec![vec![(0, 3072, 128)]],
        // Every pixel thresholds to 0xFF, so the split core is one run; the
        // overlay is the 0xC0 band, whose first delta is 1000.
        vec![vec![(0, 1000, 255), (1000, 1200, 192), (1200, 3072, 255)]],
        // Every pixel thresholds to 0x00, so the core is one run of the other
        // value; the overlay starts at pixel 0, whose delta is 0.
        vec![vec![(0, 500, 64), (500, 3072, 0)]],
    ];
    vector::build_vector(&VectorSpec {
        name: "ree-degenerate-arrays",
        description: "Four layers over one sector, two LAYR chunks and no dictionary, pinning every run-length array that holds no varints: layer 0 is one run of 0xFF (tag 0x00, run_count 1), layer 1 one run of 0x80 (tag 0x01, run_count 1, one value byte), and layers 2 and 3 are splits whose thresholded core is a single run - one of 0xFF over a 0xC0 band at 1000..1200, whose first delta is two bytes, one of 0x00 under a 0x40 band at 0..500, whose first delta is 0. Each of those arrays carries its four plane lengths as zeros: the header is written unconditionally, and a reader that skipped it would leave those bytes unconsumed. The one degenerate form that is not canonical - a split whose overlay is empty, which section 5.7 forbids for an all-0x00/0xFF slice - is its own invalid vector, split-all-binary, because a valid vector must not carry a layer a strict reader is required to reject.",
        features: &[
            "binary-ree",
            "grayscale-ree",
            "split-ree",
            "single-run-stream",
            "empty-plane-array",
            "no-dictionary",
        ],
        display: (64, 48),
        layers,
        layers_per_chunk: 2,
        split_layers: vec![2, 3],
        ..Default::default()
    })
}

/// 6 layers, the attached REE form, no dictionary, two LAYR chunks.
///
/// Every layer is stored under tag 0x03, which is the encoder's choice (spec 5.7)
/// and not the one the corpus' own tag choice makes, so each mask below is picked
/// for the shape it gives the core and the walk rather than for what it depicts.
fn attached_ree() -> Built {
    let layers: Vec<vector::Layer> = vec![
        // Six core runs, both attachment bits and both kinds of escape. Runs 0
        // and 4 open and close on an anti-aliased pixel - one at 0..8 and 60, the
        // other at 538 and 666 - while the bands at 1..7, 161..169 and 539..546
        // sit strictly inside a run and have to be positioned.
        vec![vec![
            (0, 8, 200),
            (8, 60, 255),
            (60, 61, 200),
            (161, 169, 64),
            (353, 354, 200),
            (538, 546, 128),
            (546, 666, 255),
            (666, 667, 200),
        ]],
        // No anti-aliasing at all: the core is the mask, every attachment bit is
        // clear and the overlay is empty, which is where tag 0x03 degenerates to
        // the parity-delta binary core. Run 2 is the length of run 0, so the
        // third stored entry is the zigzag of a zero difference.
        vec![vec![(100, 200, 255), (300, 3072, 255)]],
        // A core of one run: every pixel thresholds to 0xFF, so the two length
        // arrays carry no entries at all, and the run opens on the anti-aliased
        // band at 0..8.
        vec![vec![(0, 8, 200), (8, 3072, 255)]],
        // One run with anti-aliasing at both of its ends, so both of its
        // attachment bits are set and both bands between them are escapes.
        vec![vec![(0, 8, 200), (8, 3064, 255), (3064, 3072, 160)]],
        // Two core runs, the second opening on an anti-aliased pixel: the boundary
        // between the runs is what an attachment bit is for, and the odd length
        // array is empty while the even one carries the one stored length.
        vec![vec![(0, 8, 200), (8, 1508, 255), (1508, 1516, 100)]],
        // Five core runs, and the lengths shorten within each parity: run 2 is
        // shorter than run 0 and run 3 shorter than run 1, so both stored arrays
        // carry the zigzag of a negative difference.
        vec![vec![
            (0, 300, 255),
            (500, 504, 192),
            (504, 560, 255),
            (660, 3072, 255),
        ]],
    ];
    vector::build_vector(&VectorSpec {
        name: "attached-ree",
        description: "Six layers over one sector in two LAYR chunks of three layers each, no dictionary, every layer stored under tag 0x03: anti-aliased pixels at both ends of the core's first and fifth run and anti-aliased bands strictly inside three longer ones, a core run of one anti-aliased pixel between two black runs, a layer with no anti-aliasing at all whose overlay is empty, two layers whose core is a single run - one of them with anti-aliasing at both of its ends, so one byte carries both of that run's attachment bits - a layer of two runs that meets at an anti-aliased pixel, and a layer of five runs whose lengths shorten within each parity, so both stored arrays carry the zigzag of a negative difference.",
        features: &[
            "attached-ree",
            "attach-bits",
            "attach-escapes",
            "single-pixel-run",
            "single-run-stream",
            "no-antialiasing",
            "empty-plane-array",
            "no-dictionary",
        ],
        display: (64, 48),
        layers,
        layers_per_chunk: 3,
        force_attached: vec![0, 1, 2, 3, 4, 5],
        ..Default::default()
    })
}

/// 3 layers, the attached form with an empty overlay, one LAYR chunk.
///
/// The degenerate end of tag 0x03: the mask holds nothing but 0x00 and 0xFF, so
/// there is no overlay to carry and the stream is the parity-delta core alone.
/// Section 5.7 permits this form for such a layer where it permits tag 0x00, so a
/// strict reader accepts it - unlike the same layer under tag 0x02, which the
/// canonical tag choice refuses because the split form at least has an overlay
/// field to leave empty.
fn attached_degenerate() -> Built {
    vector::build_vector(&VectorSpec {
        name: "attached-degenerate",
        description: "Three layers over one sector in one LAYR chunk, no dictionary, every layer stored under tag 0x03 with an empty overlay: the parity-delta binary core alone, one run of 0xFF under a one-byte attachment array, one layer whose three core runs start at 0x00, and one of seven runs whose stored differences are zero and negative - aa_pixel_count is 0 on all three, so the escape array is empty and the four value planes are four zero lengths.",
        features: &[
            "attached-ree",
            "attach-degenerate",
            "no-antialiasing",
            "empty-plane-array",
            "no-dictionary",
        ],
        display: (64, 48),
        layers: vec![
            // One run of 0xFF: run_count 1, no stored length, one attachment byte.
            vec![vec![(0, 3072, 255)]],
            // Three core runs starting at 0x00, the first of them a black run the
            // mask never mentions.
            vec![vec![(100, 120, 255)]],
            // Seven core runs, four of whose six stored lengths differ from the
            // run of their own parity two earlier - three by zero, one by -80.
            vec![vec![(100, 200, 255), (300, 400, 255), (500, 520, 255)]],
        ],
        layers_per_chunk: 3,
        force_attached: vec![0, 1, 2],
        ..Default::default()
    })
}

/// 64 layers with a trained dictionary, four LAYR chunks.
fn dict_multi_block() -> Built {
    vector::build_vector(&VectorSpec {
        name: "dict-multi-block",
        description: "64 layers with a trained ZDIC dictionary, in four LAYR chunks of sixteen layers each, every frame carrying the dictionary's id.",
        features: &[
            "dictionary",
            "dictionary-id",
            "multi-chunk",
            "grayscale-ree",
            "split-ree",
        ],
        display: (256, 192),
        layers: vector::sparse_layers(64, 256 * 192),
        layers_per_chunk: 16,
        use_dict: true,
        dict_samples_bytes: 1024,
        split_layers: every(2, 64),
        ..Default::default()
    })
}

/// 4 layers, two sectors, one override on one of the two.
fn multi_sector() -> Built {
    // The two sectors' masks partition each layer's exposed image: sector 0
    // covers the runs listed first, sector 1 the gap between them, and no pixel
    // is exposed by both (spec 7.3).
    let layers: Vec<vector::Layer> = vec![
        vec![vec![(0, 100, 255), (200, 300, 255)], vec![(100, 200, 255)]],
        vec![vec![(0, 64, 255)]],
        vec![vec![(0, 0, 0)]], // empty layer
        vec![vec![(500, 600, 255)], vec![(600, 660, 255)]],
    ];
    vector::build_vector(&VectorSpec {
        name: "multi-sector",
        description: "Four layers with two non-overlapping sectors, the second defined by META.sectors: layer 2 carries no data at all and is the empty layer, its single sector-0 entry holding a zero length, and two LROV chunks override one layer of one sector each - sector 1 of layer 0 and sector 0 of layer 1 - so the timing of a point is the timing of that point and not of its layer.",
        features: &[
            "multi-sector",
            "sector-chunks",
            "empty-layer",
            "binary-ree",
            "sector-scoped-override",
        ],
        display: (64, 48),
        layers,
        layers_per_chunk: 2,
        meta_extra: vec![("materials", standard_grey_material())],
        overrides: vec![
            Override {
                layer: 0,
                sector_id: 1,
                fields: vec![("normal_exposure_ms", Value::from(2800))],
            },
            Override {
                layer: 1,
                sector_id: 0,
                fields: vec![("lift_slow_distance_um", Value::from(6000))],
            },
        ],
        ..Default::default()
    })
}

/// 10 layers, two sectors, one of them with a bottom range of its own.
fn sector_blend_ranges() -> Built {
    // Sector 0 covers the pixels near the origin, sector 1 a band further in, on
    // every layer, so the two masks partition each layer's exposed image.
    let layers: Vec<vector::Layer> = (0..10usize)
        .map(|index| {
            let offset = 8 * index;
            vec![
                vec![(0, 128 + offset, 255u8)],
                vec![(1600 + offset, 1728 + offset, 255u8)],
            ]
        })
        .collect();
    vector::build_vector(&VectorSpec {
        name: "sector-blend-ranges",
        description: "Ten layers over two sectors whose META.sectors entry for sector 1 carries bottom_layer_count 5 and no transition_layer_count, so sector 1 is blended over a bottom range of its own and inherits META's transition count; layer 4 is the layer where the two readings part, fully normal at 2500 ms for sector 0 and still a bottom layer at 30000 ms for sector 1, and their transition steps fall on layers 2 and 5 rather than together.",
        features: &[
            "multi-sector",
            "sector-chunks",
            "sector-layer-count",
            "per-sector-bottom-range",
            "binary-ree",
        ],
        display: (64, 48),
        layers,
        layers_per_chunk: 5,
        meta_extra: vec![("materials", standard_grey_material())],
        sector_extra: vec![("bottom_layer_count", Value::from(5))],
        ..Default::default()
    })
}

/// Password mode, AES-256-GCM, dictionary, two sealed LAYR chunks.
fn encrypted_password() -> Built {
    vector::build_encrypted_vector(
        &VectorSpec {
            name: "encrypted-password",
            description: "Password-mode AES-256-GCM: an Argon2id-wrapped session key, a sealed dictionary and metadata, and two LAYR chunks whose frames are sealed one by one under the directory index of the chunk that carries each.",
            features: &[
                "encryption",
                "password-mode",
                "aes-256-gcm",
                "argon2id",
                "dictionary",
                "sealed-frames",
                "multi-chunk",
            ],
            display: (256, 192),
            layers: vector::sparse_layers(32, 256 * 192),
            layers_per_chunk: 16,
            use_dict: true,
            dict_samples_bytes: 1024,
            split_layers: every(2, 32),
            ..Default::default()
        },
        &CryptoSpec {
            cipher_id: "A256",
            mode: 1,
            ..Default::default()
        },
    )
}

/// Machine mode, ChaCha20-Poly1305, one LAYR chunk, three recipient entries.
fn encrypted_machine() -> Built {
    let layers: Vec<vector::Layer> = vec![
        vec![vec![(0, 120, 255)]],
        vec![vec![(0, 200, 128), (300, 460, 255)]],
        vec![vec![(0, 0, 0)]],
        vec![vec![(600, 700, 255)]],
    ];
    vector::build_encrypted_vector(
        &VectorSpec {
            name: "encrypted-machine",
            description: "Machine-mode ChaCha20-Poly1305 with three recipient entries: a foreign machine, a decoy entry for our own fingerprint whose ephemeral key is the low-order point, and the real entry. A reader that unwraps the decoy without rejecting the all-zero shared secret recovers a different session key and cannot decrypt the file.",
            features: &[
                "encryption",
                "machine-binding",
                "chacha20-poly1305",
                "x25519",
                "hkdf",
                "multiple-recipients",
                "low-order-point",
            ],
            display: (64, 48),
            layers,
            layers_per_chunk: 4,
            split_layers: vec![1],
            ..Default::default()
        },
        &CryptoSpec {
            cipher_id: "C20P",
            mode: 2,
            machine_roles: &[Role::Foreign, Role::Decoy, Role::Local],
            ..Default::default()
        },
    )
}

/// Both wrapping modes in one AUTH, multi-sector content.
fn encrypted_both() -> Built {
    let layers: Vec<vector::Layer> = vec![
        vec![vec![(0, 100, 255)], vec![(200, 300, 255)]],
        vec![vec![(0, 64, 255)]],
        vec![vec![(0, 0, 0)]],
        vec![vec![(500, 600, 255)], vec![(1000, 1100, 255)]],
        vec![vec![(0, 900, 255)]],
        vec![vec![(70, 90, 200), (150, 200, 255)]],
    ];
    vector::build_encrypted_vector(
        &VectorSpec {
            name: "encrypted-both",
            description: "Both wrapping modes set in one AUTH chunk, with two sectors whose frames are sealed one by one, each under the directory index of the chunk that carries it.",
            features: &[
                "encryption",
                "password-mode",
                "machine-binding",
                "multi-sector",
                "sealed-frames",
                "aes-256-gcm",
            ],
            display: (64, 48),
            layers,
            layers_per_chunk: 2,
            split_layers: vec![5],
            meta_extra: vec![("materials", standard_grey_material())],
            ..Default::default()
        },
        &CryptoSpec {
            cipher_id: "A256",
            mode: 3,
            machine_roles: &[Role::Local],
            ..Default::default()
        },
    )
}

/// Encrypted, carrying a reusable print profile.
fn print_profile() -> Built {
    vector::build_encrypted_vector(
        &VectorSpec {
            name: "print-profile",
            description: "Password-mode AES-256-GCM with a sealed PROF chunk: profile identity, a material library, and a settings block reusing META's field names, including the experimental cure curve.",
            features: &[
                "print-profile",
                "prof-chunk",
                "profile-materials",
                "profile-uuid",
                "cure-curve",
                "sealed-content",
                "password-mode",
                "aes-256-gcm",
            ],
            display: (64, 48),
            layers: vector::repeated(4, &[(0, 150, 255)]),
            layers_per_chunk: 2,
            prof: Some(payload::prof_with(
                ProfSettings::default(),
                ProfOverrides::default(),
                &[
                    ("tilt_down_speed_deg_min", Value::from(300)),
                    ("tilt_up_speed_deg_min", Value::from(600)),
                    ("tilt_amount_pct", Value::from(100)),
                    ("chamber_heat_soak_wait_ms", Value::from(300000)),
                    ("vat_heat_soak_wait_ms", Value::from(120000)),
                ],
                &[("printer", obj!["uses_tilting_vat" => true])],
            )),
            ..Default::default()
        },
        &CryptoSpec {
            cipher_id: "A256",
            mode: 1,
            ..Default::default()
        },
    )
}

/// Plaintext, with an override chunk per distinct delta.
fn layer_overrides() -> Built {
    // A delta is written once and every pair carrying it names the same chunk, so
    // the range 6..=8 costs one chunk (section 4.5). The range 3..=5 does not
    // collapse: layer 4's set carries one field more, and a shared chunk would apply
    // that field to 3 and 5 as well.
    let ranged = |layers: std::ops::RangeInclusive<u32>, fields: Vec<(&'static str, Value)>| {
        layers
            .map(|layer| Override {
                layer,
                sector_id: 0,
                fields: fields.clone(),
            })
            .collect::<Vec<_>>()
    };
    let mut overrides = vec![Override {
        layer: 2,
        sector_id: 0,
        fields: vec![
            ("normal_exposure_ms", Value::from(2800)),
            ("lift_slow_distance_um", Value::from(6000)),
        ],
    }];
    overrides.extend(ranged(
        3..=5,
        vec![
            ("normal_exposure_ms", Value::from(2200)),
            ("wait_time_before_cure_ms", Value::from(500)),
        ],
    ));
    overrides.extend(ranged(
        6..=8,
        vec![("wait_time_after_lift_ms", Value::from(1000))],
    ));
    // Layer 4 is covered by the range and by a set of its own: the generator writes
    // one delta per pair, so layer 4's set is the range's fields plus the one the
    // single-layer override adds, and it cannot share its neighbours' chunk.
    for over in overrides.iter_mut().filter(|over| over.layer == 4) {
        over.fields
            .push(("wait_time_after_lift_ms", Value::from(900)));
    }

    vector::build_vector(&VectorSpec {
        name: "layer-overrides",
        description: "Ten layers of one sector with four LROV chunks: one layer with a delta of its own, a range of three whose middle layer carries one field more - so its neighbours share one chunk and it cannot - and a second range of three whose delta is identical on every layer, which is one chunk named by all three. An entry names one chunk or none, so nothing folds: the middle layer resolves from its own set while its neighbours resolve from the shared one.",
        features: &[
            "lrov-chunk",
            "layer-override",
            "layer-range",
            "sector-scoped-override",
        ],
        display: (64, 48),
        layers: vector::repeated(10, &[(0, 120, 255)]),
        layers_per_chunk: 5,
        overrides,
        ..Default::default()
    })
}

/// Plaintext, one override chunk per pair even where the deltas are equal.
///
/// Sharing a chunk between pairs is the encoder's choice (section 4.5), so the
/// unshared form has to keep working: a reader must not require the reuse, and a
/// validator must not demand that every chunk be named once.
fn lrov_per_pair() -> Built {
    let delta = vec![
        ("normal_exposure_ms", Value::from(2200)),
        ("wait_time_before_cure_ms", Value::from(500)),
    ];
    let overrides = (1..=3)
        .map(|layer| Override {
            layer,
            sector_id: 0,
            fields: delta.clone(),
        })
        .collect();
    vector::build_vector(&VectorSpec {
        name: "lrov-per-pair",
        description: "Five layers of one sector whose three overridden layers carry the very same delta, written as one chunk per pair. Sharing is the encoder's choice, not a rule: this file names a different chunk for every pair and no chunk twice, and a conforming reader applies what each entry names either way.",
        features: &["lrov-chunk", "layer-override", "unshared-chunk"],
        display: (64, 48),
        layers: vector::repeated(5, &[(0, 120, 255)]),
        layers_per_chunk: 5,
        overrides,
        share_identical_overrides: false,
        ..Default::default()
    })
}

/// Encrypted, with one clear and one sealed preview.
fn previews() -> Built {
    vector::build_encrypted_vector(
        &VectorSpec {
            name: "previews",
            description: "Password-mode AES-256-GCM with two PREV chunks: a large preview in the clear and a sealed icon. Preview sealing is optional even when the file is encrypted, so both forms are valid in the same file.",
            features: &[
                "previews",
                "prev-chunk",
                "clear-preview",
                "sealed-preview",
                "preview-role",
                "password-mode",
                "aes-256-gcm",
            ],
            display: (64, 48),
            layers: vector::repeated(4, &[(0, 100, 255)]),
            layers_per_chunk: 2,
            prevs: vec![
                (png::preview(400, 300, [200, 200, 200]), 1, false),
                (png::preview(16, 16, [255, 0, 0]), 3, true),
            ],
            ..Default::default()
        },
        &CryptoSpec {
            cipher_id: "A256",
            mode: 1,
            ..Default::default()
        },
    )
}

/// Encrypted, with a sealed embedded scene.
fn embedded_scene() -> Built {
    vector::build_encrypted_vector(
        &VectorSpec {
            name: "embedded-scene",
            description: "Password-mode AES-256-GCM with a sealed VOXL chunk: the scene bytes are copied in and must come back out unchanged, while LUMEN itself never parses them.",
            features: &[
                "embedded-scene",
                "voxl-chunk",
                "round-trip-payload",
                "sealed-content",
                "password-mode",
                "aes-256-gcm",
            ],
            display: (64, 48),
            layers: vector::repeated(4, &[(0, 80, 255)]),
            layers_per_chunk: 2,
            voxl: Some(payload::voxl()),
            ..Default::default()
        },
        &CryptoSpec {
            cipher_id: "A256",
            mode: 1,
            ..Default::default()
        },
    )
}

/// Plaintext, with two non-critical extensions.
fn extensions() -> Built {
    // The CMLT body is Python's `json.dumps({"corpus_bytes": 4096, "dict_size":
    // 1024})`, whose default separators are `", "` and `": "`. Every other JSON
    // payload in the corpus is indented; this one is the corpus' only inline
    // document, and serde_json's compact writer would drop the spaces.
    let cmlt = br#"{"corpus_bytes": 4096, "dict_size": 1024}"#;
    let extds = vec![
        payload::extd(Extd {
            ext_type: b"CMLT",
            ext_data: cmlt,
            ..Default::default()
        }),
        payload::extd(Extd {
            ext_type: b"DRNF",
            ext_data: b"\x01\x02\x03\x04\x05",
            vendor_id: 0x1234,
            ..Default::default()
        }),
    ];
    vector::build_vector(&VectorSpec {
        name: "extensions",
        description: "Two non-critical EXTD chunks - one reserved ORA type code and one vendor extension whose vendor id is unregistered, which section 4.12.1 permits - exercising the frame, the vendor id and critical flag bit, and the rule that readers skip extensions they do not implement.",
        features: &[
            "extd-chunk",
            "extension-frame",
            "vendor-extension",
            "reserved-type-code",
            "skippable-extension",
        ],
        display: (64, 48),
        layers: vector::repeated(4, &[(0, 60, 255)]),
        layers_per_chunk: 2,
        extds,
        ..Default::default()
    })
}

/// 6 layers with an active vat tilt cycle, bottom tilt interpolation and an
/// LROV tilt override; the required critical clear `TILT` marker is present.
fn tilting_vat() -> Built {
    vector::build_vector(&VectorSpec {
        name: "tilting-vat",
        description: "Six layers over one sector with an active tilting-vat cycle: META carries independent down/up tilt speeds and travel percentage, simultaneous_tilt_lift, chamber and vat temperatures with heat-soak waits before layer 0, bottom tilt values that blend through the transition layer, smart_kinematics true, printer.uses_tilting_vat true, one LROV override changing tilt on layer 2, and the required clear critical TILT EXTD marker.",
        features: &[
            "tilting-vat",
            "tilt-cycle",
            "tilt-marker",
            "smart-kinematics",
            "simultaneous-tilt-lift",
            "heat-soak",
            "bottom-transition-blend",
            "lrov-tilt-override",
            "binary-ree",
        ],
        display: (64, 48),
        layers: vector::repeated(6, &[(0, 120, 255)]),
        layers_per_chunk: 3,
        meta_extra: tilt_vat_meta_extra(),
        overrides: vec![Override {
            layer: 2,
            sector_id: 0,
            fields: vec![
                ("tilt_down_speed_deg_min", Value::from(200)),
                ("tilt_up_speed_deg_min", Value::from(400)),
                ("tilt_amount_pct", Value::from(50)),
            ],
        }],
        uncompressed_extds: vec![tilt_marker()],
        ..Default::default()
    })
}

/// A tilting-vat printer whose tilt fields are partial (speeds set, amount 0):
/// no tilt cycle is performed, so no TILT marker may be present.
fn tilting_vat_idle() -> Built {
    vector::build_vector(&VectorSpec {
        name: "tilting-vat-idle",
        description: "Two layers on a declared tilting-vat printer with non-zero tilt speeds but zero travel: no tilt cycle is performed and no TILT marker is present.",
        features: &[
            "tilting-vat",
            "no-tilt-cycle",
            "no-tilt-marker",
            "binary-ree",
        ],
        display: (64, 48),
        layers: vector::repeated(2, &[(0, 100, 255)]),
        layers_per_chunk: 2,
        meta_extra: vec![
            ("printer", obj!["uses_tilting_vat" => true]),
            ("tilt_down_speed_deg_min", Value::from(300)),
            ("tilt_up_speed_deg_min", Value::from(600)),
            ("tilt_amount_pct", Value::from(0)),
        ],
        ..Default::default()
    })
}

// --------------------------------------------------------------------------
// helpers
// --------------------------------------------------------------------------

/// A plaintext file carrying the given META extras, overrides and markers.
fn tilt_source(
    meta_extra: Vec<(&'static str, Value)>,
    overrides: Vec<Override<'static>>,
    uncompressed_extds: Vec<(Vec<u8>, u32)>,
) -> Built {
    vector::build_vector(&VectorSpec {
        name: "x-tilt",
        description: "source",
        display: (64, 48),
        layers: vector::repeated(4, &[(0, 100, 255)]),
        layers_per_chunk: 2,
        meta_extra,
        overrides,
        uncompressed_extds,
        ..Default::default()
    })
}

/// META extras for the active tilting-vat vector, including the simultaneous
/// motion option and thermal startup settings.
fn tilt_vat_meta_extra() -> Vec<(&'static str, Value)> {
    let mut extra = tilt_meta_extra();
    extra.extend([
        ("simultaneous_tilt_lift", Value::from(true)),
        ("chamber_temperature_c", Value::from(30.0)),
        ("vat_temperature_c", Value::from(28.0)),
        ("chamber_heat_soak_wait_ms", Value::from(300000)),
        ("vat_heat_soak_wait_ms", Value::from(120000)),
    ]);
    extra
}

/// META extras for a conforming active tilt cycle.
fn tilt_meta_extra() -> Vec<(&'static str, Value)> {
    vec![
        (
            "printer",
            obj!["name" => "Tilting test printer", "uses_tilting_vat" => true],
        ),
        ("smart_kinematics", Value::from(true)),
        ("tilt_down_speed_deg_min", Value::from(300)),
        ("tilt_up_speed_deg_min", Value::from(600)),
        ("tilt_amount_pct", Value::from(100)),
        ("bottom_tilt_down_speed_deg_min", Value::from(150)),
        ("bottom_tilt_up_speed_deg_min", Value::from(300)),
        ("bottom_tilt_amount_pct", Value::from(50)),
    ]
}

/// The clear, uncompressed ORA-standard critical TILT marker.
fn tilt_marker() -> (Vec<u8>, u32) {
    payload::extd(Extd {
        ext_type: b"TILT",
        ext_data: b"",
        ext_version: 1,
        vendor_id: 0,
        critical: true,
        flags_extra: 0,
    })
}

/// One entry of the invalid half of the manifest.
struct Invalid<'a> {
    name: &'a str,
    description: &'a str,
    expected: &'a str,
    raw: Vec<u8>,
    strict_only: bool,
    base: Option<&'a str>,
    crypto: Option<Value>,
}

impl<'a> Invalid<'a> {
    fn new(name: &'a str, description: &'a str, expected: &'a str, raw: Vec<u8>) -> Self {
        Invalid {
            name,
            description,
            expected,
            raw,
            strict_only: false,
            base: None,
            crypto: None,
        }
    }

    fn strict_only(mut self) -> Self {
        self.strict_only = true;
        self
    }

    fn base(mut self, base: &'a str) -> Self {
        self.base = Some(base);
        self
    }

    fn crypto(mut self, crypto: Value) -> Self {
        self.crypto = Some(crypto);
        self
    }
}

/// Write one invalid vector and record it.
fn emit(dir: &Path, manifest: &mut Vec<Value>, invalid: Invalid) {
    let file = format!("invalid/{}.lumen", invalid.name);
    fs::write(dir.join(format!("{}.lumen", invalid.name)), &invalid.raw).expect("vector file");

    let mut entries: Vec<(&str, Value)> = vec![
        ("name", Value::from(invalid.name)),
        ("file", Value::from(file.clone())),
        ("description", Value::from(invalid.description)),
        ("expected_failure", Value::from(invalid.expected)),
        ("strict_only", Value::from(invalid.strict_only)),
        (
            "base_vector",
            invalid.base.map(Value::from).unwrap_or(Value::Null),
        ),
        ("file_size", Value::from(invalid.raw.len())),
        (
            "file_sha256",
            Value::from(container::file_sha256(&invalid.raw)),
        ),
    ];
    if let Some(crypto) = invalid.crypto {
        entries.push(("crypto", crypto));
    }

    println!(
        "wrote {:<28} {:>6} bytes -> expects {}{}",
        file,
        invalid.raw.len(),
        invalid.expected,
        if invalid.strict_only {
            " (strict mode only)"
        } else {
            ""
        }
    );
    manifest.push(json::obj(entries));
}

/// Rewrite one chunk descriptor's flags field.
fn patch_chunk_flags(
    raw: &[u8],
    layout: &container::Layout,
    ctype: &[u8; 4],
    flags: u32,
) -> Vec<u8> {
    let mut out = raw.to_vec();
    for (index, entry) in layout.entries.iter().enumerate() {
        if entry.ctype == *ctype {
            container::write_u32(
                &mut out,
                layout.dir_offset + index * container::DESCRIPTOR_SIZE + 28,
                flags,
            );
            return out;
        }
    }
    panic!("no {:?} chunk", std::str::from_utf8(ctype).expect("ascii"));
}

/// A plaintext file carrying one PROF payload.
fn prof_vector(settings: ProfSettings, overrides: ProfOverrides) -> Vec<u8> {
    vector::build_vector(&VectorSpec {
        name: "x-prof",
        description: "source",
        display: (64, 48),
        layers: vector::repeated(4, &[(0, 200, 255)]),
        layers_per_chunk: 2,
        prof: Some(payload::prof(settings, overrides)),
        ..Default::default()
    })
    .raw
}

/// A plaintext file carrying one `LROV` chunk per distinct delta, over ten layers.
fn override_vector(overrides: Vec<Override<'static>>) -> Vec<u8> {
    vector::build_vector(&VectorSpec {
        name: "x-lrov",
        description: "source",
        display: (64, 48),
        layers: vector::repeated(10, &[(0, 120, 255)]),
        layers_per_chunk: 5,
        overrides,
        ..Default::default()
    })
    .raw
}

/// A plaintext file whose first `LROV` chunk carries `raw` as its payload.
fn lrov_raw_vector(raw: &[u8]) -> Vec<u8> {
    vector::build_vector(&VectorSpec {
        name: "x-lrov-raw",
        description: "source",
        display: (64, 48),
        layers: vector::repeated(10, &[(0, 120, 255)]),
        layers_per_chunk: 5,
        overrides: vec![Override {
            layer: 2,
            sector_id: 0,
            fields: vec![("normal_exposure_ms", Value::from(2800))],
        }],
        lrov_raw: Some(raw.to_vec()),
        ..Default::default()
    })
    .raw
}

/// A plaintext file carrying an `LROV` chunk that no entry names.
fn orphan_lrov_vector() -> Vec<u8> {
    vector::build_vector(&VectorSpec {
        name: "x-lrov-orphan",
        description: "source",
        display: (64, 48),
        layers: vector::repeated(10, &[(0, 120, 255)]),
        layers_per_chunk: 5,
        overrides: vec![Override {
            layer: 2,
            sector_id: 0,
            fields: vec![("normal_exposure_ms", Value::from(2800))],
        }],
        orphan_lrov: Some(vec![("normal_exposure_ms", Value::from(2800))]),
        ..Default::default()
    })
    .raw
}

/// A plaintext file whose two layers each carry three sectors.
fn three_sector_source() -> Built {
    let spans = |sector: usize| vec![(sector * 200, sector * 200 + 64, 255u8)];
    let layer: vector::Layer = (0..3).map(spans).collect();
    vector::build_vector(&VectorSpec {
        name: "x-three-sectors",
        description: "source",
        display: (64, 48),
        layers: vec![layer.clone(), layer],
        layers_per_chunk: 1,
        meta_extra: vec![("materials", standard_grey_material())],
        sectors: Some(Value::Array(vec![
            payload::sector_value(1, "Support", 3000),
            payload::sector_value(2, "Second support", 2500),
        ])),
        ..Default::default()
    })
}

/// A plaintext file whose frames do not declare their decompressed size.
fn frame_without_content_size() -> Vec<u8> {
    vector::build_vector(&VectorSpec {
        name: "x-content-size",
        description: "source",
        display: (64, 48),
        layers: vector::repeated(4, &[(0, 200, 255)]),
        layers_per_chunk: 2,
        omit_content_size: true,
        ..Default::default()
    })
    .raw
}

/// A plaintext file compressed with a dictionary it does not carry.
fn dictionary_without_zdic() -> Vec<u8> {
    vector::build_vector(&VectorSpec {
        name: "x-dict-absent",
        description: "source",
        display: (256, 192),
        layers: vector::sparse_layers(16, 256 * 192),
        layers_per_chunk: 8,
        use_dict: true,
        dict_samples_bytes: 1024,
        omit_zdic: true,
        ..Default::default()
    })
    .raw
}

/// A plaintext file carrying a dictionary no frame uses.
fn unused_dictionary() -> Vec<u8> {
    vector::build_vector(&VectorSpec {
        name: "x-dict-unused",
        description: "source",
        display: (256, 192),
        layers: vector::sparse_layers(16, 256 * 192),
        layers_per_chunk: 8,
        use_dict: true,
        dict_samples_bytes: 1024,
        unused_zdic: true,
        ..Default::default()
    })
    .raw
}

/// A plaintext file whose `META.light_pwm` is outside the field's `0..=255`
/// range, which section 4.2 checks rather than clamps (`pwm.range`).
fn pwm_range_vector() -> Vec<u8> {
    vector::build_vector(&VectorSpec {
        name: "x-pwm-range",
        description: "source",
        display: (64, 48),
        layers: vector::sparse_layers(4, 64 * 48),
        layers_per_chunk: 2,
        meta_extra: vec![("light_pwm", Value::from(3000))],
        ..Default::default()
    })
    .raw
}

/// A plaintext file carrying a second, identical `LTBL` chunk: the malformed
/// shape section 11.1 rejects as `presence.ltbl`.
fn duplicate_ltbl_vector() -> Vec<u8> {
    vector::build_vector(&VectorSpec {
        name: "x-duplicate-ltbl",
        description: "source",
        display: (64, 48),
        layers: vector::sparse_layers(4, 64 * 48),
        layers_per_chunk: 2,
        duplicate_ltbl: true,
        ..Default::default()
    })
    .raw
}

/// A plaintext file whose `META.sectors` names one sector twice.
fn sectors_shape_vector() -> Vec<u8> {
    vector::build_vector(&VectorSpec {
        name: "x-sectors-shape",
        description: "source",
        display: (64, 48),
        layers: two_sector_layers(),
        layers_per_chunk: 2,
        meta_extra: vec![("materials", standard_grey_material())],
        sectors: Some(Value::Array(vec![
            payload::sector_value(1, "Support", 3000),
            payload::sector_value(1, "Support again", 3000),
        ])),
        ..Default::default()
    })
    .raw
}

/// A plaintext file whose sector names a material the library does not have.
fn sector_material_vector() -> Vec<u8> {
    vector::build_vector(&VectorSpec {
        name: "x-sector-material",
        description: "source",
        display: (64, 48),
        layers: two_sector_layers(),
        layers_per_chunk: 2,
        meta_extra: vec![("materials", standard_grey_material())],
        sector_extra: vec![("material_index", Value::from(3))],
        ..Default::default()
    })
    .raw
}

/// A plaintext file whose layer 0 is stored under tag 0x03 with `defect`, and
/// whose two remaining layers are conforming attached ones.
///
/// A file pins one rule, so everything the defect does not touch is canonical:
/// layer 1 carries anti-aliasing at a core run's opening pixel and a band inside
/// it, layer 2 none at all. Layer 0's mask is what places the defect, which is
/// why each vector passes its own.
fn attach_defect_vector(defect: ree::AttachedDefect, layer: &[vector::Span]) -> Built {
    vector::build_vector(&VectorSpec {
        name: "x-attach",
        description: "source",
        display: (64, 48),
        layers: vec![
            vec![layer.to_vec()],
            // Both attachment bits and an escape strictly inside a run.
            vec![vec![(0, 4, 200), (4, 100, 255)]],
            // No anti-aliasing at all, so the overlay is empty.
            vec![vec![(300, 400, 255)]],
        ],
        layers_per_chunk: 3,
        force_attached: vec![1, 2],
        attached_defects: vec![(0, defect)],
        ..Default::default()
    })
}

/// Four layers that each carry two sectors.
fn two_sector_layers() -> Vec<vector::Layer> {
    (0..4)
        .map(|index| {
            let offset = 16 * index;
            vec![
                vec![(0, 64 + offset, 255u8)],
                vec![(200 + offset, 264 + offset, 255u8)],
            ]
        })
        .collect()
}

/// Where the frame's content-size field sits inside `frame`, read off the frame
/// header, and how wide it is (spec 4.9, zstd's frame format).
///
/// The invalid vectors that lie about the size patch the field in place, so they
/// need its position rather than a hard-coded offset: the header carries an
/// optional window descriptor, an optional dictionary id and a content-size field
/// of one, two, four or eight bytes.
fn content_size_field(frame: &[u8]) -> (usize, usize) {
    let descriptor = frame[4];
    let single_segment = descriptor & 0x20 != 0;
    let dictionary = [0usize, 1, 2, 4][usize::from(descriptor & 0x03)];
    let width = match descriptor >> 6 {
        0 => usize::from(single_segment),
        1 => 2,
        2 => 4,
        _ => 8,
    };
    (5 + usize::from(!single_segment) + dictionary, width)
}

/// A source whose single frame is wide enough to declare a four-byte size.
///
/// A 64 by 48 display of 32 layers in one group is at most 5 bytes per pixel per
/// slice of decompressed data - a few hundred kilobytes - while the frame's own
/// declaration has four bytes to lie in.
fn allocation_bound_source() -> Built {
    vector::build_vector(&VectorSpec {
        name: "x-allocation",
        description: "source",
        display: (64, 48),
        layers: dense_layers(32, 64 * 48),
        layers_per_chunk: 32,
        ..Default::default()
    })
}

/// `count` layers of alternating one-pixel runs, which REE cannot compress.
fn dense_layers(count: usize, total: usize) -> Vec<vector::Layer> {
    (0..count)
        .map(|start| {
            let mut spans = Vec::new();
            let mut pos = start % 2;
            let mut value = 255u8;
            while pos + 1 < total {
                spans.push((pos, pos + 1, value));
                value = if value == 255 { 128 } else { 255 };
                pos += 2;
            }
            vec![spans]
        })
        .collect()
}

/// A plaintext file carrying the given extensions.
fn extd_vector(extds: &[Extd]) -> Vec<u8> {
    vector::build_vector(&VectorSpec {
        name: "x-extd",
        description: "source",
        display: (64, 48),
        layers: vector::repeated(4, &[(0, 50, 255)]),
        layers_per_chunk: 2,
        extds: extds.iter().map(|extd| payload::extd(*extd)).collect(),
        ..Default::default()
    })
    .raw
}

/// The material entry several vectors carry in META.
fn standard_grey_material() -> Value {
    Value::from(vec![obj![
        "name" => "Standard Grey",
        "brand" => "DragonFruit",
        "family" => "standard",
        "density_g_ml" => 1.1,
        "color_rgba" => vec![128, 128, 128, 255],
    ]])
}

/// The layer indices `step, step * 2, ...` below `count`.
fn every(step: usize, count: usize) -> Vec<usize> {
    (0..count).step_by(step).collect()
}

/// The LAYR payload's offset in a built vector.
fn layr_of(built: &Built) -> usize {
    built.layout.offset(b"LAYR")
}

/// Offset of one of the seven trailing `u32` fields of `HEAD`'s payload.
///
/// Field 0 is `display_width_px`, 1 `display_height_px`, 2 `build_width_um`,
/// 3 `build_depth_um`, 4 `build_height_um`, 5 `layer_height_um`, 6
/// `total_layers`.
fn head_u32_offset(raw: &[u8], layout: &container::Layout, field: usize) -> usize {
    let off = layout.offset(b"HEAD");
    let name_len = container::read_u32(raw, off + 4) as usize;
    off + 16 + name_len + field * 4
}

/// Patch one `HEAD` trailing `u32` and repair the trailer CRC.
fn patch_head_u32(built: &Built, field: usize, value: u32) -> Vec<u8> {
    let mut b = built.raw.clone();
    let off = head_u32_offset(&b, &built.layout, field);
    container::write_u32(&mut b, off, value);
    container::repack(&b, &built.layout)
}

/// Index in the directory of the `occurrence`-th descriptor carrying `tag`.
fn descriptor_index(built: &Built, tag: &[u8; 4], occurrence: usize) -> usize {
    built
        .layout
        .entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.ctype == *tag)
        .nth(occurrence)
        .map(|(index, _)| index)
        .unwrap_or_else(|| panic!("no {}.{occurrence}", String::from_utf8_lossy(tag)))
}

/// Patch a descriptor field: 0 type, 4 offset (`u64`), 12 `usz` (`u64`),
/// 20 `csz` (`u64`), 28 flags (`u32`).
fn descriptor_field_offset(layout: &container::Layout, index: usize, field: usize) -> usize {
    layout.dir_offset + index * container::DESCRIPTOR_SIZE + field
}

/// A plaintext, one-layer, single-sector file with one custom `(layer, sector)`
/// slice; the rest of the file stays canonical so the REE check named by the
/// vector is the first failure.
fn custom_ree_file(stream: &[u8]) -> Vec<u8> {
    vector::build_vector(&VectorSpec {
        name: "x-custom-ree",
        description: "source",
        display: (64, 48),
        layers: vec![vec![vec![(0, 100, 255)]]],
        layers_per_chunk: 1,
        slice_override: Some((0, 0, stream.to_vec())),
        ..Default::default()
    })
    .raw
}

/// A plaintext file with `extra` META overrides and four single-sector layers.
fn plain_meta_file(extra: Vec<(&'static str, Value)>, remove: Vec<&'static str>) -> Vec<u8> {
    vector::build_vector(&VectorSpec {
        name: "x-plain-meta",
        description: "source",
        display: (64, 48),
        layers: vector::repeated(4, &[(0, 100, 255)]),
        layers_per_chunk: 2,
        meta_extra: extra,
        meta_remove: remove,
        ..Default::default()
    })
    .raw
}

/// A plaintext file carrying a valid `PROF` whose `settings` carry `extra`.
fn prof_settings_file(extra: &[(&'static str, Value)]) -> Vec<u8> {
    vector::build_vector(&VectorSpec {
        name: "x-prof-settings",
        description: "source",
        display: (64, 48),
        layers: vector::repeated(4, &[(0, 200, 255)]),
        layers_per_chunk: 2,
        prof: Some(payload::prof_with(
            ProfSettings::default(),
            ProfOverrides::default(),
            extra,
            &[],
        )),
        ..Default::default()
    })
    .raw
}

/// Patch one byte range in an uncompressed chunk payload and repair the CRC.
fn patch_payload(
    raw: &[u8],
    layout: &container::Layout,
    tag: &[u8; 4],
    offset: usize,
    bytes: &[u8],
) -> Vec<u8> {
    let mut b = raw.to_vec();
    let base = layout.offset(tag) + offset;
    b[base..base + bytes.len()].copy_from_slice(bytes);
    container::repack(&b, layout)
}

/// A file whose one `LAYR` frame contains a `(layer, sector)`'s custom stream.
fn slice_file(stream: &[u8]) -> Vec<u8> {
    custom_ree_file(stream)
}
