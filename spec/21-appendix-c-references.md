# References

<!-- Part of the LUMEN Format Specification. Section numbers (`§3.1`) are stable anchors across the parts. -->

## Appendix C: References

### C.1 Standards & RFCs

| Reference | Topic |
|-----------|-------|
| [zstd RFC 8878](https://datatracker.ietf.org/doc/html/rfc8878) | Zstandard compression algorithm |
| [Protocol Buffers Varint Encoding](https://protobuf.dev/programming-guides/encoding/#varints) | Continuation-bit varint format used for REE |
| [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) | The requirement keywords of [§2.1](01-overview.md#21-requirement-keywords) |
| [AES-256-KW (RFC 3394)](https://datatracker.ietf.org/doc/html/rfc3394) | Key wrapping for session key encryption |
| [Argon2id (RFC 9106)](https://datatracker.ietf.org/doc/html/rfc9106) | Memory-hard password KDF |
| [X25519 ECDH (RFC 7748)](https://datatracker.ietf.org/doc/html/rfc7748) | Elliptic-curve key agreement for machine binding |
| [ChaCha20-Poly1305 (RFC 8439)](https://datatracker.ietf.org/doc/html/rfc8439) | AEAD cipher option |
| [AES-GCM (NIST SP 800-38D)](https://csrc.nist.gov/publications/detail/sp/800-38d/final) | AEAD cipher option |
| [SHA-256 (FIPS 180-4)](https://csrc.nist.gov/publications/detail/fips/180/4/final) | Merkle tree hash function |
| [CRC-32C (RFC 3720 §12.1)](https://datatracker.ietf.org/doc/html/rfc3720#section-12.1) | Castagnoli CRC for file trailer |

### C.2 DragonFruit Project Internals

| Reference | Topic |
|-----------|-------|
| [`DragonFruit/docs/dev/voxl-format-spec.md`](https://github.com/Open-Resin-Alliance/DragonFruit/blob/main/docs/dev/voxl-format-spec.md) | VOXL native scene container specification (embedded via VOXL chunk, [§4.11](10-scene-chunks.md#411-voxl---embedded-scene-chunk)) |
| [`test-vectors/`](https://github.com/Open-Resin-Alliance/LumenFormat/tree/main/test-vectors) | Conformance corpus: byte-exact vectors and an independent validator ([§11.6](17-validation.md#116-conformance-corpus)) |
| [`rust/dragonfruit-slicing-engine/src/encoders/mod.rs`](https://github.com/Open-Resin-Alliance/DragonFruit/blob/main/rust/dragonfruit-slicing-engine/src/encoders/mod.rs) | `FormatEncoder` and `RleStreamEncoder` trait contracts |
| [`rust/dragonfruit-slicing-engine/docs/ARCHITECTURE.md`](https://github.com/Open-Resin-Alliance/DragonFruit/blob/main/rust/dragonfruit-slicing-engine/docs/ARCHITECTURE.md) | Slicing engine architecture overview |
| [`rust/dragonfruit-slicing-engine/src/rle.rs`](https://github.com/Open-Resin-Alliance/DragonFruit/blob/main/rust/dragonfruit-slicing-engine/src/rle.rs) | Core RLE types consumed by the LUMEN REE encoder |

### C.3 Related Format Specifications

| Reference | Topic |
|-----------|-------|
| [UVTools](https://github.com/sn4k3/UVTools) | Community reverse-engineering of the formats compared in [§12](18-comparison.md#12-comparison-with-existing-formats) |
| [UVTools format implementations](https://github.com/sn4k3/UVtools/tree/master/UVtools.Core/FileFormats) | `ChituboxFile`, `CTBEncryptedFile`, `GooFile`, `GooV5File`, `AnycubicZipFile`, `NanoDLPFile` - the source for §12's competitor columns |
| [GOO file format](https://github.com/elegooofficial/GOO) | Elegoo binary format |
| [NanoDLP format](https://docs.nano3dtech.com/manual/format/) | NanoDLP ZIP-based format |
| [ZIP APPNOTE](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT) | ZIP archive format (used by Anycubic ZIP and NanoDLP; referenced for LUMEN's chunk-directory-at-end design) |
