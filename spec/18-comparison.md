# Comparison with existing formats

<!-- Part of the LUMEN Format Specification. Section numbers (`§3.1`) are stable anchors across the parts. -->

## 12. Comparison with Existing Formats

| Feature | CTB v5 | GOO v3.0 | Anycubic ZIP | NanoDLP | **LUMEN v1.1** |
|---------|--------|----------|--------------|---------|-------------|
| Container | Flat binary; pointer tables | Flat binary; ~195 KB header | ZIP; JSON + RLE layers | ZIP; JSON + PNG layers | Chunk directory at EOF |
| Endianness | LE | BE | LE RLE; N/A JSON/PNG | N/A JSON/PNG | LE |
| Metadata | Fixed binary | Fixed binary | JSON + binary in ZIP | JSON in ZIP | JSON in typed chunks |
| Layer encoding | 7-bit grayscale RLE | 0x55-framed RLE | PW0 RLE; PWSZ contours | PNG per layer | REE tags `0x00`-`0x03` |
| Compression | RLE | RLE | DEFLATE per entry | DEFLATE per PNG | zstd + dictionary |
| Cross-layer compression | No | No | No | No | Yes — shared dictionary |
| Encryption | XOR mask; AES-256-CBC variant | No | No | No | Optional AEAD |
| Encryption purpose | Vendor obfuscation | — | — | — | User security — opt-in |
| Per-layer overrides | Yes — fixed fields | Yes — fixed fields | Yes — exposure, lift | Yes — cure, thickness | Yes — sparse `LROV` |
| Embedded print profile | No | No | Yes — JSON | Yes — `profile.json` | Yes — `PROF` |
| Embedded source scene | No | No | No | Yes — `plate.stl` | Yes — `VOXL` |
| Multi-material | No | No | No | No — flags only | Yes — sectors |
| Extensibility | No | No | No | No | Yes — `EXTD` |
| Max resolution | 32-bit | 65,535 px | 32-bit JSON | 32-bit JSON | 2²⁸ − 1 px |
| Preview images | 2× RGB15 | 2× RGB565 | 3× PNG | 1× PNG | 1+N PNG |
| AA support | 7-bit RLE | 4/8-bit RLE | PW0; PWSZ | 8-bit PNG | 8-bit REE |
| Temperature control | No | No | Profile only | Profile only | Chamber + vat targets |
| Resin cure curve | No | No | Yes | No | Yes — experimental |
| Per-layer integrity | None | 8-bit sum complement | ZIP CRC-32 | ZIP CRC-32 | SHA-256 Merkle + CRC-32C |
| Validation | Encrypted signature only | Checksum + magic | ZIP CRC-32 | ZIP CRC-32 + manifests | Integrity plus structural checks |

**Method and scope**

- Competitor columns follow UVTools' format implementations: `ChituboxFile`/`CTBEncryptedFile`, `GooFile`, `AnycubicZipFile`, `NanoDLPFile`.
- GOO v5 adds index and extension tables, partitioned VUF layer images and an MD5 file checksum.
- Anycubic ZIP covers UVTools' `.pm4u`, `.pm7`, `.pm7m`, `.pwsz`, `.pp1` and `.pp1m` files; earlier drafts called it AFZ.

These columns give context, not specifications of those formats.
