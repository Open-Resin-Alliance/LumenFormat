# Reader validation requirements

<!-- Part of the LUMEN Format Specification. Section numbers (`§3.1`) are stable anchors across the parts. -->

## 11. Reader Validation Requirements

Every rule below is named `<group>.<rule>`, and implementations SHOULD report the failing
rule under that name, which is also how the conformance corpus names it
([§11.6](#116-conformance-corpus)).

**Order.** A validator reports the first failure it reaches, and the tables below are in
the order it is expected to reach them: the framing (§11.1), then the semantics that need no
decompression (§11.2), then the layer data and the encryption units (§11.3, §11.4), within
each table in the order written. A file can break more than one rule - a layer table whose
first entry names no `LROV` chunk while that chunk sits unreferenced breaks two - and the
order is what decides which one is named, so a validator that reports a different violation
of the same file is not wrong about the file, only about the order. The conformance corpus
names, for each vector, the check its order reaches first; where a vector is built to break
two rules, its manifest entry says so.

**Retired names.** This revision made a sector structural - one `LAYR` chunk and one
optional `LROV` chunk per `(layer, sector)`, addressed by the layer table - so the checks
that named the old shapes are retired, and their names MUST NOT appear in a conforming
validator's report:

| Retired rule | Why it is gone |
|--------------|----------------|
| `sect.*`, `presence.sect` | The chunk is withdrawn. |
| `sector.count_match` and the in-band sector-framing rules | The framing no longer exists. |
| `layr.block_*`, `layr_header` and block-table rules | The block table and per-layer header are gone. |
| `ltbl.block_index_in_range`, `ltbl.offsets_within_block` | Neither a block index nor a per-block decompressed size exists. |
| `lrov.entry_form`, `lrov.layer_index_range`, `lrov.layer_range_order`, `lrov.sector_id_defined` | An `LROV` chunk names neither a layer nor a sector. |
| `lrov.identity_consistent` | A sector's identity is META's and is stated once. |
| `ltbl.empty_layer_no_bytes` | There is no companion field left to contradict. |
| `header.chunk_count` | The directory is read from that field, so it has no independent length to disagree with it: a count that is too large fails `header.dir_offset`, and the entries are read under `dir.descriptor`. |
| `layr.allocation_bound` | The bound is shared with every other compressed chunk as `frame.allocation_bound`. |

What replaced them is named in the tables below.

### 11.1 Structural Validation

**File envelope**

| Check | Requirement |
|-------|-------------|
| `header.magic` | Magic bytes `LUMN` at offset 0. |
| `trailer.magic` | Trailer magic `LEND` at `file_size - 8`. |
| `trailer.crc32c` | Trailer CRC-32C matches `bytes[0 .. file_len-8]`. |
| `header.version` | `header.version` is recognized. |
| `header.flags_reserved` | `header.flags` clears the retired bits: bits 0, 2 and 4 are `0`. Bits 5-31 are unassigned, and a reader MUST ignore them ([§3.1](02-file-structure.md#31-file-header)). |
| `header.dir_offset` | `header.dir_offset` is within the file, and the whole directory fits inside it. |
| `dir.descriptor` | Every chunk descriptor is readable as a 32-byte entry. This is where `header.chunk_count` is spent: the directory *is* that many entries read from `header.dir_offset`, so a count that runs past the end of the file fails `header.dir_offset` and the entries themselves are read here. There is no separate `header.chunk_count` check - the count has no independent source of truth to disagree with ([§11](#11-reader-validation-requirements), retired names). |
| `header.total_uncompressed_size` | If `header.total_uncompressed_size != 0`, it equals the sum of every chunk's `size_uncompressed`. |

**Chunk layout**

| Check | Requirement |
|-------|-------------|
| `dir.overlap`, `dir.chunk_extent` | Chunks do not overlap, and no chunk's stored extent lies outside the file or inside the directory. A chunk's stored extent is `[offset, offset + size_compressed)` when `size_compressed > 0`, and `[offset, offset + size_uncompressed)` when `size_compressed == 0`. Exception: null descriptors (`offset == 0`). A `LAYR` chunk's extent follows the same rule: its `size_uncompressed` is the container's byte length, and a sealed container's is `size_compressed` ([§4.9](09-layer-data.md#49-layr---layer-data-chunk)). |
| `presence.head`, `dir.head_first` | `HEAD` chunk present, exactly one, and the first entry in the directory. The offset it sits at is the descriptor's business: a gap between the fixed header and the first payload is legal ([§3](02-file-structure.md#3-file-structure)), and a validator MUST NOT require `HEAD` at offset 32. |
| `presence.meta` | `META` chunk present, and exactly one. |
| `presence.ltbl` | `LTBL` chunk present, and exactly one. A second layer table is this check's failure rather than something a reader picks from: two tables can disagree about which chunk holds a layer's data and where its slice starts, and nothing in the file resolves that. |
| `presence.layr` | At least one `LAYR` chunk present; each is at least 4 bytes (its `layr_version`) and holds exactly one frame after that field. |
| `presence.prof`, `presence.lhas`, `presence.voxl` | Each of `PROF`, `LHAS` and `VOXL` is present at most once; a second chunk with the same tag is invalid rather than a first-wins case. |

**Version fields**

| Check | Requirement |
|-------|-------------|
| `head.version`, `ltbl.version`, `zdic.version`, `auth.version`, `meta.version`, `layr.version` | `HEAD.head_version`, `LTBL.table_version`, `ZDIC.zdic_version`, `AUTH.auth_version` and `META.meta_version` are recognized, and so is the `layr_version` of every `LAYR` chunk - the field is per chunk, so one unrecognized value is enough. |

**Payload frames**

| Check | Requirement |
|-------|-------------|
| `auth.frame` | The `AUTH` payload is long enough for the sections it declares. |
| `zdic.dict_size`, `zdic.single` | `ZDIC`, when present, is well formed: `dict_size` does not exceed 112 640 bytes and the chunk holds that many bytes, and no more than one non-null `ZDIC` chunk is present. The chunk ends where the dictionary ends: a writer MUST NOT append anything after it, and a reader MAY ignore bytes it finds there - slack inside a chunk is not a failure in either mode, because nothing is read from it. |
| `presence.zdic`, `layr.dict_id_match`, `zdic.dict_id_match`, `layr.dict_id_absent` | A dictionary is present exactly when the `LAYR` frames use one: if any frame references a zstd dictionary (dictionary ID `!= 0`), exactly one `ZDIC` chunk is present and every frame that references a dictionary references *that* one; if no frame references a dictionary, no `ZDIC` chunk is present and every frame's dictionary ID is `0`. An encoder may compress one frame without the dictionary another frame uses, so a frame that reports none is not a mismatch - "the file carries a dictionary nothing uses" is this rule's own failure, reported as `presence.zdic`, and it is reported after the frames' half so a file that breaks both is named by the frames' rule. |
| `lhas.frame`, `lhas.hash_algorithm`, `lhas.layer_count` | If `LHAS` chunk present, its payload is long enough for its header and hashes, `hash_algorithm` is `0x01`, `hash_size` is `32`, and `layer_count` equals `HEAD.total_layers`. As with `ZDIC`, the chunk ends after the last leaf hash and trailing bytes are ignored rather than rejected. |

### 11.2 Semantic Validation

**Layer table and sectors**

| Check | Requirement |
|-------|-------------|
| `head.total_layers`, `ltbl.layer_count` | `HEAD.total_layers > 0` and `HEAD.total_layers == LTBL.layer_count`. |
| `ltbl.entry_size` | `LTBL.entry_size >= 28`. The entry layout is fixed through offset 28; future versions may append fields after offset 28, and readers stride by `entry_size` to skip unknown trailing fields. |
| `ltbl.entry_count` | `LTBL.entry_count` equals the sum of `1 + additional_sector_count` over each layer's first entry, the table holds exactly that many entries and **ends exactly there** - a payload shorter or longer than `entry_count` entries is this check's failure, not `ltbl.entry_size` - and `additional_sector_count` is `0` on every non-first entry. |
| `ltbl.layer_index_range` | The entries describe every layer the header declares and no other: walking the table from layer 0 reaches layer `HEAD.total_layers-1` and stops, and no entry names a layer outside that range. |
| `ltbl.sector_ids_ascending`, `ltbl.sector_id_unique` | Within a layer, `sector_id` ascends, and no two entries carry the same `sector_id`. |
| `ltbl.first_entry_is_sector_zero` | A layer's first entry is sector 0's: its `sector_id` is `0`. |
| `ltbl.first_layr_in_range` | Every `LTBL` entry's `first_layr` is a directory index whose chunk is a `LAYR` chunk. |
| `ltbl.first_lrov_in_range`, `ltbl.first_lrov_null` | `first_lrov` is `0` or a directory index whose chunk is an `LROV` chunk. `0` says that `(layer, sector)` has no overrides; what contradicts it is an `LROV` chunk no entry names whose payload no named chunk also carries - a set of overrides that can never be applied to anything, which is a `0` that lies. A chunk that no entry names but whose payload *is* carried by a named chunk contradicts nothing: those values are applied at the pairs that name their twin, so that file is the orphan case, not this one. |
| `lrov.orphan` | Every `LROV` chunk is named by at least one entry: the entry that names a chunk is the only thing that places it, so a chunk no entry names holds overrides nothing applies. Two or more entries naming one chunk is legal - that is one delta covering all of them - and is not this check's failure. |

**HEAD flags and geometry**

| Check | Requirement |
|-------|-------------|
| `head.multi_sector_flag` | The `MULTI_SECTOR` flag (header bit 1) is set exactly when some layer carries more than one sector. |
| `head.layer_height` | `HEAD.layer_height_um > 0`. |
| `head.build_dims` | `HEAD.build_width_um > 0`, `HEAD.build_depth_um > 0`, `HEAD.build_height_um > 0`. |
| `head.frame` | `HEAD.encoder_name_len <= 256`, and `HEAD.size_uncompressed == 44 + encoder_name_len`: the fixed fields before and after the name total 44 bytes, so a v1 `HEAD` chunk is exactly `44 + encoder_name_len` bytes and there is no room in it for a field this revision does not define. |
| `head.display_pixels` | `HEAD.display_width_px × display_height_px > 0`. |

**META**

| Check | Requirement |
|-------|-------------|
| `meta.json` | The META payload is a JSON object. |
| `meta.required_fields` | META JSON contains all required fields: `meta_version`, `normal_exposure_ms`, `bottom_exposure_ms`, `bottom_layer_count`, `transition_layer_count`, `layer_height_um`, `lift_slow_distance_um`, `lift_slow_speed_um_min`, `retract_fast_distance_um`, `retract_fast_speed_um_min`. |
| `meta.time_integer` | Every `*_ms` field in META, and `estimated_print_time_sec`, is a JSON integer. A value with a fractional part such as `2500.5` is invalid; the rule covers the timing fields of META's `sectors` entries too, since they are META's fields. See [§4.2](05-meta.md#42-meta---metadata-chunk) for the encoders' and readers' obligations. |
| `pwm.range` | Every `light_pwm` and `bottom_light_pwm` - in META, in a `META.sectors` entry, in an `LROV` payload and in a `PROF`'s `settings` - is within `0..=255` ([§4.2](05-meta.md#42-meta---metadata-chunk)). A duty outside that range is a slicer that has mistaken a percentage or a wider scale for the field, and a reader never clamps it: the two readings print at different powers. |
| `tilt.amount_range` | Every `tilt_amount_pct` and `bottom_tilt_amount_pct` - in META, in a `META.sectors` entry, in an `LROV` payload and in a `PROF`'s `settings` - is a JSON integer within `0..=100` ([§4.2](05-meta.md#42-meta---metadata-chunk)). A value outside that range, or with a fractional part, is invalid and a reader never clamps it. |
| `tilt.speed_integer` | Every `tilt_down_speed_deg_min`, `tilt_up_speed_deg_min`, `bottom_tilt_down_speed_deg_min` and `bottom_tilt_up_speed_deg_min` - in META, in a `META.sectors` entry, in an `LROV` payload and in a `PROF`'s `settings` - is a JSON integer `>= 0`. |
| `tilt.capability_flag` | If any tilt field in META, a `META.sectors` entry or an `LROV` payload is non-zero, `META.printer.uses_tilting_vat` is `true` ([§4.2](05-meta.md#42-meta---metadata-chunk)). |
| `meta.exposure` | `META.normal_exposure_ms > 0` and `META.bottom_exposure_ms > 0`, as integer comparisons. |
| `meta.layer_height` | `META.layer_height_um > 0`. |
| `meta.materials_shape` | If `META.materials` is present, it is a non-empty array and every entry has a non-empty `name`. |
| `meta.sectors_shape` | `META.sectors`, when present, is an array of JSON objects, each carrying an integer `sector_id >= 1`, unique across the array. |
| `meta.sector_material_index` | If `META.sectors[i].material_index` is present, `META.materials` exists, is non-empty and contains that index. |
| `meta.cure_curve` | If `META.cure_curve` present, `dp_um > 0`, `ec_mj_cm2 > 0.0`, `e0_mj_cm2 >= 0.0`. |
| `meta.temperature_range` | If `META.chamber_temperature_c` or `vat_temperature_c` present, values are in range `[0.0, 120.0]`. |
| `printer.tilt_flag` | `META.printer.uses_tilting_vat` and `PROF.printer.uses_tilting_vat`, when present, are JSON booleans; when `PROF.printer` is present, non-zero tilt values in `PROF.settings` require `PROF.printer.uses_tilting_vat` to be `true`. |
| `meta.smart_kinematics` | If `META.smart_kinematics` is present, it is a JSON boolean. |
| `meta.simultaneous_tilt_lift` | If `META.simultaneous_tilt_lift` is present, it is a JSON boolean. |

**AUTH and LROV**

| Check | Requirement |
|-------|-------------|
| `presence.auth`, `auth.cipher_known` | `AUTH` is present, and exactly one `AUTH` chunk exists, exactly when the `ENCRYPTED` flag is set; its cipher is recognized. |
| `lrov.json` | Each `LROV` payload is a JSON object. |
| `lrov.time_integer` | Every `*_ms` field in an `LROV` payload is a JSON integer. |

**PROF**

| Check | Requirement |
|-------|-------------|
| `prof.profile_identity` | If `PROF` chunk present, `profile_name` and `profile_version` are non-empty strings. |
| `prof.profile_type` | If `PROF` chunk present, `profile_type` is one of `"material"`, `"printer"`, `"combined"`. |
| `prof.settings_exposure` | If `PROF` chunk present, `settings.normal_exposure_ms > 0` and `settings.bottom_exposure_ms > 0`, as integer comparisons. |
| `prof.settings_time_integer` | Every `*_ms` field in `PROF.settings` is a JSON integer. |
| `prof.settings_layer_height` | If `PROF` chunk present, `settings.layer_height_um > 0`. |
| `prof.cure_curve` | If `PROF.settings.cure_curve` present, `dp_um > 0`, `ec_mj_cm2 > 0.0`, `e0_mj_cm2 >= 0.0`. |
| `prof.profile_uuid` | If `PROF` chunk present with `profile_uuid`, the UUID string is well-formed (36 characters, 8-4-4-4-12 hex pattern). |
| `prof.materials_shape` | If `PROF.materials` is present, it satisfies the same shape rules as `META.materials`. |

**PREV, LHAS, VOXL and EXTD**

| Check | Requirement |
|-------|-------------|
| `prev.flags` | If `PREV` chunk present, `preview_role` is 0-3 and reserved flag bits 5-31 are 0 ([§4.6](08-print-control.md#46-prev---preview-image-chunk)). |
| `prev.png_signature` *(strict)* | If `PREV` chunk present, its payload begins with the PNG signature and its `IHDR` is well-formed ([§4.6](08-print-control.md#46-prev---preview-image-chunk)). |
| `lhas.root_recompute` | If `LHAS` chunk present, recompute Merkle root from `layer_hashes` and verify it matches `merkle_root`. |
| `lhas.leaf_match` *(strict)* | If `LHAS` chunk present, decompress and hash each layer; verify against `layer_hashes`. |
| `voxl.signature` *(strict)* | If `VOXL` chunk present, the payload is recognizable as VOXL: it begins with the V2 magic `VOXL` or with the V1 JSON document marker `{` ([§4.11](10-scene-chunks.md#411-voxl---embedded-scene-chunk)). Whether it is a *valid* VOXL file is VOXL's business, checked by whatever parses the scene; a print reader never needs to know. |
| `extd.frame` | Every `EXTD` payload is at least 8 bytes: `ext_version` and `ext_type` make up the fixed part of the frame ([§4.12](10-scene-chunks.md#412-extd---extension-chunk)). |
| `extd.ext_type` | `EXTD` `ext_type` is four ASCII characters. |
| `extd.flags` | `EXTD` reserved flag bits - 0-3, 5-7 and 25-31 - are 0 ([§4.12](10-scene-chunks.md#412-extd---extension-chunk)). |
| `extd.critical` | Any `EXTD` chunk that a reader does not implement MUST NOT carry `critical = 1`: such a file is unprintable to that reader rather than printable with approximations ([§4.12](10-scene-chunks.md#412-extd---extension-chunk)). |
| `extd.tilt_marker` | An `EXTD` chunk with `vendor_id = 0` and `ext_type = TILT` sets `critical = 1`, has `ext_version = 1`, carries an empty `ext_data`, and is stored unsealed and uncompressed; a file contains at most one such marker. A `TILT` type under another vendor ID is a vendor extension, not this marker ([§4.12](10-scene-chunks.md#412-extd---extension-chunk)). |
| `extd.tilt_presence` | A file that performs a vat tilt cycle on any layer - through `META`, a sector override, bottom/transition interpolation, or an `LROV` override - contains exactly one ORA-standard `TILT` marker; a file that performs no tilt cycle contains none ([§4.12](10-scene-chunks.md#412-extd---extension-chunk)). |

### 11.3 Layer Data Validation (post-decompression)

**Frame and slice bounds**

| Check | Requirement |
|-------|-------------|
| `layr.content_size_present` | Before decompressing, a `LAYR` frame declares its content size. The descriptor does not carry the frame's output length, so a frame without one is rejected rather than allocated for ([§4.9](09-layer-data.md#49-layr---layer-data-chunk)). |
| `frame.allocation_bound` | A frame MUST NOT be decompressed without a bound on what it may expand to. A `LAYR` frame's declared content size is at most what the chunk's slices justify - grayscale REE costs at most about 5 bytes per pixel plus framing per slice - and every other compressed chunk's frame is at most 4096 times its stored length, so a corrupt or hostile file cannot force an unbounded allocation. The non-`LAYR` bound is a guard rather than a property of the data: a legitimate `META`, `PROF`, `LROV` or `VOXL` payload of mostly one repeated byte can exceed it, which is why it is generous, and a file that trips it is refused rather than sized for. |
| `layr.frame_decompressed_size` | Decompressing a `LAYR` frame succeeds and yields exactly the size the frame declares, and no more. |
| `ltbl.offset_within_chunk`, `ltbl.slices_disjoint` | For each `LTBL` entry: `data_offset + data_size` is within the decompressed output of the chunk `first_layr` names, and entries naming one chunk do not overlap. |

**REE decoding**

| Check | Requirement |
|-------|-------------|
| `ree.varint` | All varints are well-formed: minimally encoded (no overlong forms), terminated within the containing buffer, at most 10 bytes outside a significance-plane array, and at most 4 bytes inside one - a continuation bit in plane 3 calls for a fifth plane that does not exist ([§5.2](11-layer-encoding.md#52-varint-encoding)). |
| `ree.tag` | Layer encoding tag is in `{0x00, 0x01, 0x02, 0x03}`. Reject any layer with an unknown tag. |
| `ree.split_positions` | Split-encoded layers (tag `0x02`): `aa_pixel_count` does not exceed `total_pixels + 1`, `aa_positions` values are strictly increasing and every position is `< total_pixels`, and `aa_values` holds exactly `aa_pixel_count` bytes. |
| `ree.attach_positions` | Attached-encoded layers (tag `0x03`): every escape position is strictly increasing, is `< total_pixels`, and lies strictly inside the core run it attaches to - its offset in that run is neither `0` nor the run's last pixel. |
| `ree.attach_count` | Attached-encoded layers (tag `0x03`): `aa_pixel_count` does not exceed `total_pixels + 1`, equals the number of overlay pixels the attachment bits and the escapes describe, and `escape_count` does not exceed it; every stored overlay value is a byte. |
| `ree.attach_bits` *(strict)* | Attached-encoded layers (tag `0x03`): no attachment bit addresses a run at or past `run_count`, no run of one pixel sets both of its bits, and the bits past the last run are clear. |
| `ree.attach_threshold` *(strict)* | Attached-encoded layers (tag `0x03`): every overlay value is neither `0x00` nor `0xFF` and thresholds (`v >= 128`) to the value of the core run it sits in. |
| `ree.first_value` | For binary REE (tag `0x00`) and attached REE (tag `0x03`): `first_value` must be `0x00` or `0xFF`. |
| `ree.end_positions` | REE streams decode to strictly increasing end positions, and the last end position equals `total_pixels`. |

**Planes and canonical forms**

| Check | Requirement |
|-------|-------------|
| `ree.planes` *(strict)* | Significance planes ([§5.3.1](11-layer-encoding.md#531-significance-planes)): a stream's four plane lengths describe planes that are prefix-closed - a non-empty plane may not follow an empty one - and every byte of those planes belongs to a varint. |
| `ree.data_size`, `ree.no_trailing_bytes` | A slice's stored bytes and its `data_size` agree: the stream at `data_offset` consumes exactly `data_size` bytes with nothing left over, and a slice with `data_size == 0` carries no stream at all - it is an all-black `(layer, sector)` ([§5.7](11-layer-encoding.md#57-canonical-encoding)). |
| `ree.no_run_count_zero` *(strict)* | A slice MUST NOT use the non-canonical `run_count == 0` form; an all-black slice is stored with `data_size == 0` and no bytes ([§5.3](11-layer-encoding.md#53-binary-ree-no-anti-aliasing)). |
| `ree.run_lengths` *(strict)* | Binary REE (tag `0x00`): every stored run length is `>= 1`, the implicit final run length is `>= 1`, and the lengths sum to exactly `total_pixels`. |
| `ree.grayscale_runs` *(strict)* | Grayscale REE (tag `0x01`): every run length is `>= 1` and no two adjacent runs carry the same value. |
| `ree.grayscale_all_binary` *(strict)* | A slice whose pixels are all `0x00`/`0xFF` is not stored as grayscale REE; it uses tag `0x00`. |
| `ree.split_all_binary` *(strict)* | The same tag choice for split REE: a slice whose pixels are all `0x00`/`0xFF` has no anti-aliasing to overlay, so it is not stored as tag `0x02` - an empty overlay over a thresholded core is a stream a strict validator rejects. |
| `ree.split_threshold` *(strict)* | Split REE (tag `0x02`): the binary component thresholds at `v >= 128`, and the overlay covers exactly the pixels whose value is neither `0x00` nor `0xFF`. |
| `sector.partition` *(strict)* | The sector masks of one layer are pairwise disjoint: no pixel is exposed by two sectors of the same layer. Two sectors of a layer live in different `LAYR` chunks, so this compares the slices the layer's entries name ([§7.3](13-sectors.md#73-sector-mask-invariant)). What the masks together *cover* is not this check's business and cannot be: the file does not carry the geometry the masks came from. |

### 11.4 Encryption Validation

**Chunk sealing**

| Check | Requirement |
|-------|-------------|
| `crypt.chunk_flags` | If `ENCRYPTED` flag set, all `LAYR`/`META`/`PROF`/`LROV`/`VOXL`/`ZDIC` chunks have the encrypted flag set, every `LAYR` frame is at least 28 bytes (one sealed unit), and every `LAYR` frame is individually sealed ([§9.3](15-encryption.md#93-encryption-format)). |
| — | If `ENCRYPTED` flag set, `HEAD`, `AUTH`, `LTBL` and `LHAS` do **not** have the encrypted flag set - they are the plaintext spine a reader uses before it has a key - and a `LAYR` chunk's 4-byte version field is plaintext inside its sealed chunk ([§9.1](15-encryption.md#91-design-principles)). `PREV` and `EXTD` may be sealed or not; both are conforming. |
| `crypt.no_key` | If the `ENCRYPTED` flag is clear, no chunk descriptor sets the encrypted bit: there is no key in the file that could open such a chunk ([§9.1](15-encryption.md#91-design-principles)). |
| `crypt.unit_index_binding` | Each sealed unit opens with `associated_data = chunk_type \|\| 0x00 \|\| unit_index_le_u32`, where `unit_index` is `0` for a single-unit chunk and the `LAYR` chunk's directory index for a `LAYR` chunk. A sealed frame presented at another `LAYR` chunk's directory index therefore fails its tag check: an implementation that opens it anyway has not bound the unit to its identity. |
| `crypt.tag_verify` | Auth tag verifies for each encrypted chunk (decryption integrity check). |

**AUTH and key recovery**

| Check | Requirement |
|-------|-------------|
| `crypt.mode_empty` | `AUTH.mode` has at least one bit set. |
| `crypt.password_section_len` | If `AUTH.mode` bit 0 is set, `password_section_len >= 65` (the fixed password section size; see [§4.4.1](07-chunk-auth.md#441-password-section)). |
| `crypt.machine_section_len` | If `AUTH.mode` bit 1 is set, `machine_section_len >= 104` and `machine_section_len % 104 == 0` (must contain at least one complete recipient entry; see [§4.4.2](07-chunk-auth.md#442-machine-binding-section)). |
| `crypt.recipient_entry`, `crypt.low_order_point` | Machine-binding entries are well formed, and an exchange that yields the all-zero shared secret is rejected rather than used as a KEK ([§4.4.2](07-chunk-auth.md#442-machine-binding-section)). |
| `crypt.key_unwrap`, `crypt.no_key` | A wrapped session key that does not unwrap is reported as an unwrap failure, and a file whose key cannot be recovered - wrong password, or no recipient entry matching this machine - is refused rather than partially decrypted. |

**Resource limits**

| Check | Requirement |
|-------|-------------|
| `crypt.argon2_budget` | Argon2id parameters are within the reader's supported budget. Readers MUST reject a file whose derivation cost exceeds that budget rather than attempting it - a hostile file can otherwise exhaust memory. Recommended ceilings: `iterations <= 10`, `memory_kib <= 4 194 304`, `parallelism <= 16`. |

### 11.5 Validation Levels

| Level | Typical use | Behavior |
|-------|-------------|----------|
| **Loose** (default) | Printing | Accept structurally valid files. Skip unknown chunks and fields - ones this revision does not define, or that the reader has no use for, such as `PREV`, `PROF` or `LHAS`. Skipping never reaches a chunk the reader must act on: an `LROV` chunk a reader cannot honor makes the file unprintable to it, not printable without overrides ([§4.5](08-print-control.md#45-lrov---layer-override-chunk)). |
| **Strict** | File verification tools | Enforce all semantic validations. Warn on non-critical issues, error on critical ones. |

Checks marked *(strict)* above MUST NOT fail a loose-mode read: a loose reader accepts them,
a strict validator rejects them.

**Always enforced.** The duration integer checks (`meta.time_integer`,
`prof.settings_time_integer`, `lrov.time_integer`), the PWM range check (`pwm.range`), the
tilt amount range check (`tilt.amount_range`) and the tilt speed integer check
(`tilt.speed_integer`) are not strict-only. A duration with a fractional part, a duty outside
`0..=255`, a tilt amount outside the integer range `0..=100`, and a tilt speed that is not a
nonnegative integer are type or range violations rather than canonicalization preferences, so
a loose reader rejects them too. They cover every duration in the timing namespace - META's
`sectors` entries are META's fields, so `meta.time_integer` covers them - and
`meta.time_integer` also covers META's `estimated_print_time_sec`, which is whole seconds
rather than milliseconds ([§4.2](05-meta.md#42-meta---metadata-chunk)). Whether a reader
*additionally* rejects integral floating-point syntax such as `2500.0` is the reader's
choice, and no file may rely on either answer.

### 11.6 Conformance Corpus

The repository carries byte-exact test vectors and an independent validator under
[`test-vectors/`](https://github.com/Open-Resin-Alliance/LumenFormat/tree/main/test-vectors).
Implementations SHOULD validate against them.

- **Valid vectors** pin the uncompressed structures they contain exactly - the file header,
  `HEAD`, `META` with its `sectors` entries, `AUTH`, `LTBL`, every `LAYR` chunk's
  `layr_version` and the decompressed output of its frame, `LHAS`, every REE stream, the
  chunk directory and the trailer. They also record the settings a conforming reader must
  resolve for a sample of `(layer, sector)` points, which pins the
  [§8](14-layer-timing.md#8-per-layer-settings-model) pipeline - base values, bottom and
  transition blending, absent-field defaults, and the `LROV` overrides a reader is required
  to apply ([§4.5](08-print-control.md#45-lrov---layer-override-chunk)) - rather than only
  the bytes.
- **Invalid vectors** fail the check their manifest entry names, which is the first one the
  order of [§11](#11-reader-validation-requirements) reaches in that file. A file that
  breaks two rules has one failure named, and the vector's manifest entry says which and
  why.
- **Compressed payloads** are pinned by property: the manifest records the zstd version and
  level, each frame's dictionary ID and its declared content size, and a validator asserts
  those rather than re-deriving bytes. The vector's own SHA-256 pins the whole file as
  committed, frames included, for the zstd version that built it. Encrypted vectors carry
  their test password and recipient key in the manifest.
- **Coverage** is not exhaustive. The corpus exercises single- and multi-sector layer data,
  the empty-slice form, all four encoding tags, dictionary compression, files with more
  than one `LAYR` chunk, both encryption modes and both ciphers, and every chunk type this
  specification defines. The `LAYR` unit-index binding is exercised by such a file: two
  `LAYR` chunks whose sealed frames are interchangeable in shape, so moving one to the other
  chunk's directory index is a failure rather than an accepted file.
- **Transport-level pins.** Two things are pinned at the transport level only: the `VOXL`
  payload is byte-exact while VOXL's own validation stays outside this specification, and
  `EXTD` covers the frame and the flag semantics while individual extension payloads remain
  vendor-defined and are not pinned. See `test-vectors/README.md` for the check-name
  convention and the full scope.
