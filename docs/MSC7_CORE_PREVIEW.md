# Native MSC7 compression-core preview

`M7R0` is a laboratory envelope for exercising the native MSC7 compression
pipeline. It is intentionally non-stable, not encrypted, not authenticated,
not binding evidence, and not part of the MSC1–MSC6 compatibility contract.
The stable writer and the default Python CLI remain unchanged.

The separate [authenticated native preview](MSC7_AUTH_PREVIEW.md) now streams
the exact `M7R0` bytes through the non-stable `M7A0` envelope. That addition
does not change `M7R0` bytes or turn this inner envelope into an authenticator.

## Pipeline

- Mosaic Gear v1 CDC with the existing 16/64/256 KiB parameters and table.
  The scanner skips the first 16,383 bytes, where no Gear cut is possible.
  [M7T0](MSC7_AUTH_PREVIEW.md) adds explicit large-file edges and can split
  a short inserted prefix from an exact match. This can produce shorter records.
- SHA-256 exact-match deduplication to earlier chunk starts within a bounded
  8 MiB decoded-output window.
- The deterministic solid-research routing concepts: byte entropy at 7.75 for
  high entropy, a 3.0 low-entropy standard threshold, and a 2-bit delta4
  entropy advantage.
- Standard lane: raw LZMA2 preset 3, tuned to a 256 KiB dictionary.
- Delta lane: delta4 followed by zstd level 5.
- High-entropy records use zstd level 1. For records of at least 516 bytes
  the encoder samples four spans of 128 differences at lag four. At most 96
  distinct differences trigger a delta4 + zstd level 1 trial. The trial must
  beat both the plain zstd payload and raw bytes.
- Exact record-size fallback: compressed and raw candidates both include the
  fixed 16-byte record descriptor; ties use raw.
- A single worker runs inline. Multiple workers use a private Rayon pool
  with ordered output. Either setting emits identical inner bytes.

Input is consumed as a byte stream. At most 8 MiB of decoded records are
assembled in a segment before compression and ordered emission. Decode checks
all declared lengths before allocation, caps segments at 8 MiB, caps records
at 256 KiB, uses constant-time offset lookup, caps retained history at 1,024
records, and enforces caller-configurable total input, output, segment, record,
and expansion ceilings. Default encode/decode limits are mutually compatible
through 8 GiB of decoded data; callers can select lower limits for untrusted
laboratory inputs.

## Laboratory envelope

All integers are little-endian. The 32-byte header contains `M7R0`, its fixed
length, the three CDC sizes, the segment limit, the deduplication window, and a
zero reserved field. Each `SG07` segment contains its sequence number, decoded
size, record-table and payload sizes, and the SHA-256 of the decoded segment.

Each 16-byte record declares data or backward reference, codec, decoded size,
and either payload size or backward decoded-byte distance. Data payloads follow
the complete descriptor table in descriptor order. `END7` records the segment,
decoded-byte, and record totals plus SHA-256 of the complete decoded stream.
Any unsupported field, nonzero reserved bit, inconsistent total, truncation,
out-of-window reference, digest mismatch, or trailing byte is rejected.

The SHA-256 fields are corruption checks only. An attacker can recompute them.

## CLI

```text
mosaic-msc7-lab encode [--threads N] [--max-input-bytes N] [INPUT|-] [OUTPUT|-]
mosaic-msc7-lab decode [LIMIT OPTIONS] [INPUT|-] [OUTPUT|-]
mosaic-msc7-lab inspect [LIMIT OPTIONS] [INPUT|-]
mosaic-msc7-lab benchmark [--threads N] [INPUT|-]
```

`encode` and `decode` accept files or standard streams. `inspect` performs a
full bounded decode to a sink so its report is not based on unverified
metadata. `benchmark` is a convenience command and intentionally loads its
input and encoded result in memory; use direct encode/decode commands for
bounded-memory process measurements. File outputs are written to a sibling
temporary file, flushed and synchronized, and atomically published only after
the complete operation succeeds. Exact-path, symlink, hardlink, and redirected
standard-input aliases are rejected before publication.

Decode limit options are `--max-output-bytes`, `--max-encoded-bytes`,
`--max-segments`, `--max-records`, and `--max-expansion-ratio`.

## Adaptive encoder comparison

The [raw Windows results](../.ecc/benchmarks/msc7-adaptive-core.json)
compare `62f6cff` and `f407cf6`. Both were built with
`cargo build --locked --release -p mosaic-msc7-core` in separate worktrees.
To repeat, run the following from the newer checkout using the two release
binaries in baseline-first order.

```text
python scripts/compare_native_core.py OLD_BINARY NEW_BINARY --runs 7 --output comparison.json
```

The script generates public corpus v2, restores each archive with the opposite
revision and compares paths, directory entries and file hashes. Authenticated
tree sizes include the manifest, authentication and padding. The size check
uses test-only scrypt log₂(N) 14. The writer default remains 17.

| Authenticated tree | Earlier bytes | New bytes |
| --- | ---: | ---: |
| Full corpus including manifest | 707,712 | 432,256 |
| Duplicate and shifted files | 395,392 | 133,248 |
| Other 12 folders, measured separately | unchanged | unchanged |

The full tree shrank 38.9%. This corpus includes exact and shifted copies.
Results depend on redundancy, ordering and the 8 MiB window. Extra file cuts
can cost space on unrelated inputs. The comparison includes dependency
updates and measures the complete change between revisions.

The following in-memory M7R0 medians use seven alternating process runs per
build and worker count, excluding disk publication and encryption. The
script verifies identical inner bytes with one and eight workers and compares
restored bytes in both directions. Speeds below are MiB/s with one worker.

| Input | Encode before → after | Decode before → after | Encoded bytes before → after |
| --- | ---: | ---: | ---: |
| Concatenated public payloads | 40.9 → 42.7 | 160.4 → 167.8 | 702,700 → 702,700 |
| Random | 195.4 → 228.1 | 441.2 → 509.3 | 8,390,560 → 8,390,560 |
| Repeated random | 277.0 → 338.4 | 664.2 → 689.8 | 1,162,922 → 1,162,922 |
| Synthetic four-channel walk | 183.1 → 123.4 | 414.4 → 324.5 | 4,195,504 → 1,673,884 |
| Integer ramp | 104.7 → 123.6 | 362.9 → 472.6 | 4,191 → 4,191 |

The walk exposes a speed cost for a 60.1% space saving. Eight-worker encode
was close at 202.5 versus 201.7 MiB/s. Decode still slowed. These local
diagnostics do not qualify as Competitive Contract results.

## Earlier diagnostic

At implementation commit `c50698e1f8bbf7f482fad31e117783443ef0daa4`, a
deterministic 64 MiB standard-lane input encodes to 5,145,673 bytes (ratio
0.0766765). Three in-memory runs per tier produce median encode throughput of
42.049 MiB/s with one worker and 145.347 MiB/s with eight; median decode
throughput across the six runs is 184.374 MiB/s. Both thread tiers emit the
same archive SHA-256, and the restored input hash matches exactly. This
convenience-command result excludes disk publication time and is not binding
competitive evidence. Raw timings and hashes are in
`.ecc/benchmarks/msc-v0.41-low-bit-zstd-native-core.json`.

## Deliberate gaps

`M7R0` itself has no AEAD framing or KDF. `M7A0` supplies a non-stable
authenticated outer composition and now has a path-only private ABI3 Python
binding. The M7T0 directory stream uses both layers. Stable codec identifiers,
permanent compatibility fixtures, independent review and cross-platform
qualification remain open before a format freeze.
