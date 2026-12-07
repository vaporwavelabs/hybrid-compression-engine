# Hybrid dedup + compression engine (Phase II prototype)

## 1. Summary of the write-up

The paper argues that classic codecs (LZ77, DEFLATE, LZMA) only see redundancy inside a small sliding window, so storage systems should layer three things:

1. **Content-defined chunking + hashing.** FastCDC cuts the stream at content-defined boundaries (stable under inserts/shifts), SHA-256 keys each chunk, and a dedup index turns repeats into 8-byte pointers. This is cheap and runs inline.
2. **Modality routing.** Media is detected and sent to a perceptual-hash (near-duplicate) and neural-codec track; text/code/binaries go to a lossless track.
3. **Entropy coding with a safety net.** zstd (optionally with dictionaries) or ANS, with a raw fallback when compression would expand the data.

It lists five Phase I bugs and Phase II fixes: a naive XOR boundary test (fix: a gear hash with normalized masks), no expansion check (fix: raw fallback), chunking media before detecting it (fix: detect first, whole-file media), hex-string hash keys (fix: raw 32-byte digests), and no on-disk header (fix: a 16-byte header with magic, flags, length, CRC32). It ends with a three-tier deployment: inline dedup, near-line zstd, and offline GPU neural archival.

## 2. What's in this folder

| File | Purpose |
|---|---|
| `hybridstore.py` | The engine and CLI (commands below) |
| `bench.py` | Builds the sample datasets, checks round trips, runs an incremental-backup run and the corruption test, compares against baselines |
| `bench_large.py` | Packs, verifies and restores one large file (default 2 GiB) and reports peak memory |
| `test_hybridstore.py` | Checks for streaming, snapshots, v1 compatibility, crash recovery, path safety and large media |
| `hybridstore.cmd` | Windows launcher that uses the local `.venv` |
| `bench_results.txt` | Output of the original benchmark run (Linux container, v1 engine) |
| `bench_results_3090.txt` | Output of the latest benchmark run on a Windows 11 / RTX 3090 PC |

Requirements: Python 3.10+, numpy, `zstandard` (optional; without it only zlib is used), Pillow (optional, for near-duplicate image hashing), and `imagecodecs` (optional, only for `--jpeg`). `--recompress` needs nothing extra.

### Commands

```
python hybridstore.py pack   <input_dir> <store> [--level N] [--workers N] [--filters] [--jpeg] [--recompress] [--max]  # new store (overwrites)
python hybridstore.py backup <input_dir> <store> [--level N] [--workers N] [--filters] [--jpeg] [--recompress] [--max]  # add a snapshot; creates the store if missing
python hybridstore.py list   <store>                             # show snapshots
python hybridstore.py unpack <store> <output_dir> [--snapshot N] # default: newest snapshot
python hybridstore.py verify <store>                             # check every file of every snapshot
```

### Incremental backups, streaming and portability (v2 store format)

* **Snapshots in one store.** `backup` appends new packs plus a new manifest to the end of an existing store and never rewrites older data. Each manifest records the previous manifest's offset, so a store is a chain of snapshots, and any snapshot can be restored.
* **A persistent dedup index.** Each manifest also lists the chunk digests it added (32-byte SHA-256 plus an 8-byte pointer). The next `backup` loads these and dedups against everything already in the store without decoding any packs. The cost is 40 bytes per unique chunk (about 0.5% of the unique data at the 8 KiB average). This is why a single-run ratio is about 2% lower than with v1, for example 5.25x instead of 5.36x on the code set.
* **Crash safety.** Packs and the manifest are flushed to disk before the footer that publishes them. If a run is interrupted, readers ignore the unfinished tail with a warning and use the last complete snapshot, and the next `backup` truncates the tail. A run that fails with an error is rolled back.
* **Streaming.** Files are read in 8 MiB segments. Chunk boundaries are only tested at least `min_size` (2 KiB) past the start of a chunk, so hashing a buffer that starts at a boundary gives exactly the same cuts as hashing the whole file, and streaming produces the same chunks as v1. The reader decodes blocks from disk on demand, with a 256 MiB cache of decoded packs, and restores each file to a temporary name that is renamed only after its SHA-256 has been checked. Memory no longer grows with file or store size.
* **Large media.** Media and archives up to 64 MiB are still stored as one object. Larger ones, such as long videos, are chunked like other data (so identical regions still dedup) but packed separately. Media blocks are probed only with fast zstd-3 because they are almost always incompressible. That made 6 PNG blocks in the mixed set fall back to raw (1.97x instead of 1.99x).
* **Portable paths.** Manifest paths always use `/`. Unpack accepts `/` or `\`, so stores move between Windows and Linux, and it rejects `..`, empty components and (on Windows) drive letters or `:`.
* **v1 stores** still read. `backup` can append to them; the first time, it rebuilds the index by hashing their chunks once.

Not done yet: removing old snapshots (needs reference counts and a compaction pass).

### Speed (multi-threaded packing)

* **Faster chunking.** The gear hash is now built by doubling (`H_2m[i] = H_m[i] + (H_m[i-m] << m)`): 6 numpy passes instead of 64, with identical output (a test checks it against the 64-term definition). Segments of large files are split into 1 MiB pieces hashed on worker threads; each piece re-reads the 63 bytes before it, so the cuts are exactly the same.
* **Parallel compression.** Closed packs are compressed on a thread pool (zstd and zlib release the GIL) and written strictly in pack order, with at most 256 MiB of packs in flight. Each thread has its own compressor objects.
* **Small files read ahead.** Files up to 8 MiB are read, chunked and hashed in worker threads ahead of the writer, which only does the dedup lookups and pack assembly.
* **One codec pass.** zlib-9 is no longer tried next to zstd-19 by default: it never won on these data sets and took about three times as long as zstd-19 itself. `BlockCodec(zlib_level=9)` brings it back.
* **Deterministic.** The store is byte-identical whatever the worker count (checked by a test), so threading cannot change what gets restored.
* `--workers N` sets the thread count (default: CPU count, at most 16; `1` turns threading off). `--level N` sets the zstd level (default 19). On packs of source code, level 9 compresses about 15x faster for about 9% less ratio.
* **WAV, BMP and TIFF** are now chunked and compressed like ordinary data instead of being stored as media with only a fast zstd-3 probe, since they are usually uncompressed.

Measured on the Ryzen 7 5800 (8 cores) with real folders on the G: drive (a SATA HDD):

| Folder | Input | Before | Now | Store before → now |
|---|---|---|---|---|
| `SFX_Warzone` (94 WAV files) | 162 MB | not timed | 23.5 MB/s | 117 MB → 112 MB |
| `stack_hat` (12,979 files) | 256 MB | 0.8 MB/s | 11.7 MB/s | 43 MB added in both |

With many small files, the remaining limit is the single writer thread (per-chunk dedup lookups and manifest building), not compression: `--level 9` on `stack_hat` only reached 16 MB/s.

### Lossless JPEG recompression (`--jpeg`, opt-in)

`--jpeg` stores JPEG photos about 15-20% smaller and restores the original file byte for byte. It uses JPEG XL's JPEG transcoding (libjxl, through `pip install imagecodecs`): the JPEG's own DCT coefficients are re-coded with a stronger entropy coder, and everything else (markers, EXIF, padding, data after the end of the image) is kept as reconstruction data. Nothing is decoded to pixels or re-quantised, so it is not a lossy re-encode.

* **Only when it is exact and smaller.** The writer decodes every transcoded JPEG again and keeps the result only if it rebuilds the input exactly and beats the usual zstd-3 media probe. JPEGs libjxl cannot take (arithmetic-coded, truncated, damaged) are stored as before. Restores still check each block's CRC and each file's SHA-256.
* **Format.** A new block codec (6, `jpeg`) holds the JPEG XL stream for a media block containing one whole JPEG file (up to 64 MiB). Without `--jpeg` stores are byte-identical to earlier versions. Reading a `--jpeg` store needs imagecodecs; without it, or with an older hybridstore, it stops with an error instead of restoring anything wrong.
* **Hardened decoder.** Before decoding, the JPEG XL header must show one still frame of at most 134 megapixels and at most 256 pixels per byte of the JPEG the block header claims (real photos are 2-20; a flat grey 64 MP JPEG is about 170). The output goes into a buffer of exactly the claimed size. That keeps a tiny crafted block from asking for gigabytes. The writer only transcodes JPEGs inside the same limits.
* **Speed.** Packing JPEG-heavy folders is slower (this 4-core container: 54 MB/s without, 11.5 MB/s with, on 31 MB of photos), and restoring them is too (0.2 s vs 1.8 s for the same 31 MB, about 17 MB/s), since each photo is rebuilt rather than copied.

Measured on 29 real JPEGs (camera samples, OpenCV and YOLO test photos, 3.2 MB): 16.8% smaller store; the larger photos alone (> 30 KB) shrink 13-20% each. Small JPEGs dominated by EXIF data sometimes do better with zstd, which is still picked when it wins.

### Deflate rebuild (`--recompress`, opt-in)

Zip-based files (zip, docx/xlsx/pptx, odt, epub, jar, whl, apk), gzip files (.gz, .tgz, .svgz), PNG and PDF keep their contents as deflate streams, which zstd cannot shrink further. With `--recompress` the store keeps those streams *inflated*, together with the zlib settings that wrote them (level, memLevel, window, strategy), and compresses the result with zstd. On restore, zlib runs again with the same settings and the original file comes back byte for byte. `--max` turns on `--filters`, `--recompress` and, when imagecodecs is installed, `--jpeg`.

* **Only when it is exact.** A stream is used only if some zlib setting reproduces it exactly; the whole file is then rebuilt once and compared with the original before anything is written. Streams no setting reproduces (Microsoft Office writes its own deflate, for example), and everything between streams, are kept as they are. Restores still check each block's CRC and each file's SHA-256.
* **Any Python can restore.** Python 3.14 on Windows (and Fedora's Python) ship zlib-ng, which writes different deflate bytes for the same settings. The store therefore never trusts the running zlib blindly: a self-test against known classic-zlib output decides whether it can be used, and otherwise restore uses a built-in pure-Python port of classic zlib's encoder (byte-identical to zlib in 1,200 randomised comparisons; slow, about 0.3 MB/s). Packing needs classic zlib (Python 3.13 or earlier on Windows); on zlib-ng it prints a note and stores those files as before.
* **Format.** Codec 7 is now an extension codec whose first payload byte names the transform (1 = deflate rebuild), so later transforms do not need new codec numbers. Without `--recompress` stores are byte-identical to earlier versions; an older hybridstore stops with "unknown codec 7" instead of restoring anything wrong.
* **Hardened decoder.** The recipe may be at most 256 MiB inflated, its zstd frame must declare that size, and its segment table must add up to the exact file size before any deflate work starts. The writer stops inflating a file once it passes the same limit.
* **Limits.** Only files stored whole (media up to 64 MiB) are rebuilt. Two versions of the same document still dedup only when identical; chunking the inflated contents would also dedup edits, and is a possible next step.

Measured on real files from PyPI packages (this 4-core container, zstd level 19, sizes are the store):

| Files | Input | Default store | `--recompress` | Change |
|---|---:|---:|---:|---:|
| 5 wheels (zip) | 26.4 MB | 26.1 MB | 18.0 MB | -31.2% |
| 2 source .tar.gz | 5.9 MB | 5.9 MB | 4.0 MB | -31.7% |
| 150 PNG (various encoders) | 4.6 MB | 4.3 MB | 3.6 MB | -17.7% |
| 80 docx/pptx/xlsx (mostly Office-made) | 8.1 MB | 5.2 MB | 5.0 MB | -3.8% |
| 40 PDF | 14.2 MB | 5.2 MB | 5.1 MB | -1.6% |
| all 277 | 59.2 MB | 46.8 MB | 35.7 MB | -23.7% |

Packing those 59 MB took 33 s instead of 0.6 s (zstd level 19 now runs on about 180 MB of inflated data; `--level 9` is much faster), and unpacking 5.4 s. `--filters` now also tries delta strides 6 and 8 (16-bit RGB and RGBA samples): 11% smaller on a set of TIFFs, readable by earlier v2 readers.

### How each Phase II fix is implemented

* **FastCDC:** a 256-entry 64-bit gear table derived from SHA-256 (deterministic), with normalized chunking (a strict mask before the 8 KiB average, a loose mask after it) and 2 KiB / 64 KiB min/max sizes. Boundaries use the *high* bits of the hash, because in `h = (h<<1)+G[b]` the low bits depend on only the last few bytes. The hash is computed with numpy in 64 passes, and a test confirms it matches the rolling update exactly. A 3-byte prepend re-aligned all 110 boundaries on 1 MiB of random data.
* **Dedup index:** `dict[bytes(32)] -> int` pointer. Each pointer is 8 bytes: `pack_id << 20 | index`.
* **Media before chunking:** magic-byte detection for PNG, JPEG, GIF, WebP, MP4, AVI, PDF, ZIP, gzip, bzip2, xz, 7z and zstd, run on the file's first bytes before chunking (WAV, BMP and TIFF are detected but routed as ordinary data). Files up to 64 MiB are stored as one object in their own block and are never sliced (see v2 notes for larger ones).
* **Expansion guard:** each block is compressed with zstd-19 (plus zlib-9 if enabled) and the smallest result is kept. If no candidate is strictly smaller than the input, the block is written raw (codec bits = 0).
* **16-byte header:** `'HCB' | flags u8 | orig_len u32 | stored_len u32 | crc32(original) u32`. The CRC is computed on the decoded bytes, so it also catches codec bugs.
* **Integrity:** every file also stores its SHA-256. `unpack` and `verify` recompute it and raise `IntegrityError` if it doesn't match, so a restore is bit-exact or it fails. Unpack also rejects path traversal in the manifest.
* **Neural codec:** `NeuralCodec` is a clearly marked stub and is disabled. Learned image codecs are lossy and need PyTorch plus model weights, which conflicts with this project's bit-exact goal.

### One addition beyond the paper: solid packs

When each ~8 KiB chunk was compressed on its own, the result lost badly to plain `zstd -19` (3.49x vs 5.86x on code). This is because each chunk loses the context of its neighbours. Two fixes were tested:
* **Trained zstd dictionary** (per-chunk mode, `pack_target=0`): 3.49x → 4.34x.
* **Solid 1 MiB packs** (the default): unique chunks are appended to a pack, and the pack is compressed as one block: 5.35x. Restic and Borg use the same approach. The cost is that reading one chunk means decoding up to 1 MiB.

## 3. Measured results (this container, single thread, pure Python)

| Dataset | Input | Hybrid (packs) | Hybrid (per-chunk+dict) | zstd-3 | zstd-19 | zstd-19 --long |
|---|---|---|---|---|---|---|
| Code: Python stdlib, one copy | 10.3 MB | **5.35x** | 4.34x | 4.40x | 5.86x | 5.87x |
| Backups: 3 snapshots, ~3% files edited per night | 30.9 MB | **15.71x** | 12.80x | 4.40x | 5.97x | 17.43x |
| Mixed: logs, JSON, JPEG/PNG, random, gzip | 11.1 MB | **1.97x** | 1.92x | 1.87x | 1.97x | 1.97x |

* **Round trip:** 2,164/2,164 files were bit-exact in both modes on all three sets. This was checked independently by comparing the restored files byte-for-byte with the originals.
* **Corruption:** 200 out of 200 random single-bit flips in a store were detected (by CRC, SHA-256 or a structure check). None restored silently wrong data.
* **Throughput:** about 2–5 MB/s pack and 45–330 MB/s unpack. Packing is slow because it is pure Python trying both zlib-9 and zstd-19 on every block. It is not tuned.

**What the numbers say**
* Dedup is where the gains come from, and only when data repeats. On backups it removed 20.5 MB of the 30.9 MB before compression ran.
* On a single copy of source code, dedup barely helps (114 KB saved), and plain zstd-19 still beats the engine by about 9%.
* `zstd --long` (a 128 MiB window) beat the engine on backups too (17.4x vs 15.7x) because all the snapshots fit in its window. The engine's advantage is structural rather than in the ratio: random access per chunk, dedup across files and volumes far larger than any window, and per-block integrity checks.
* JPEGs, gzip and random data don't compress. They went through the raw fallback, which is the correct behaviour.

## 4. Claims in the write-up that look unsupported

* **The benchmark ratio table** (zstd 2.5–3.2x, FastCDC+zstd 4.1–5.8x, neural 8–24x, hybrid 6.5–14.2x, and the MB/s figures) has no source, dataset or method, and none of the references support it. These ratios depend almost entirely on how much the data repeats: here the same engine scored 1.97x on one dataset and 15.7x on another. The table also puts *lossy* neural ratios next to *lossless* ones, which isn't a like-for-like comparison.
* **"Filters 30–50% of redundant writes"** in Tier 1 is uncited and depends on the workload. It was 1% on the code set here and 66% on the backup set.
* **"FastCDC + zstd-19 beats zstd-3 by about 2x"** did not hold up when chunks were compressed one at a time. That only happens with solid packing or real duplication.
* **The citations are not tied to claims.** Almost every paragraph cites the same block [1]–[8]. Refs 1/5 and 3/6 are duplicates, ref 9 is never cited, and ref 7 is a vendor blog.
* **arXiv 2609.21309** would be a September 2026 paper. That date is plausible today and not in the future, but its existence could not be checked from here because arxiv.org is blocked in this environment. Check it before relying on it.
* **The cross-entropy formula** (H(p,q) = H(p) + KL(p‖q)) is missing from the paste, but the prose describes it correctly.
* **pHash near-duplicate delta + neural codec vs. integrity:** a pixel residual against a master image cannot rebuild the original JPEG/PNG *file bytes*, and neural codecs are lossy. Either one breaks bit-exact restore unless the original or a lossless file-level delta is also stored. In this run, the dHash check also flagged 10 of 13 synthetic images as "near duplicates" because they share a gradient, so thresholds need real tuning before anything is merged on that basis. Near-duplicates are only reported here; nothing acts on them.

## 5. Suggested next steps

Use zstd's own long-distance matching inside packs, delta-compress similar chunks (find them by sketch or resemblance), add refcounts/GC so old snapshots can be deleted (the index is now persisted, see v2 notes), move dedup lookups and manifest building off the single writer thread for folders with many small files, and add a lossless JPEG recompressor (for example, a Brunsli/JPEG XL-style transcode) instead of a lossy neural codec.
