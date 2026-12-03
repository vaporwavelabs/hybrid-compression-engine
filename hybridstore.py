#!/usr/bin/env python3
"""
hybridstore.py - Phase II hybrid dedup + compression engine (prototype).

Pipeline per input file:
  1. Modality check on the file's first bytes, before any chunking (magic
     bytes). Media / already-compressed containers up to 64 MiB are stored as
     a single object; larger ones are chunked like everything else but packed
     separately and only probed with a fast codec.
  2. Everything else is cut with FastCDC-style content-defined chunking
     (256-entry gear table, normalized masks, min/avg/max sizes). Files are
     read as a stream in 8 MiB segments, so memory use does not grow with
     file size.
  3. Each chunk is keyed by its raw 32-byte SHA-256 digest. A hit in the
     dedup index writes only an 8-byte pointer into the file manifest.
  4. Unique chunks are appended to ~1 MiB "packs" that are compressed as one
     block (keeps cross-chunk context) with the best of zstd / zlib; if
     neither is strictly smaller, the pack is stored raw. With pack_target=0
     each chunk is its own block and a trained zstd dictionary is used.
  5. Every stored block has a 16-byte header:
        magic(3) 'HCB' | flags(1) | orig_len(u32) | stored_len(u32) | crc32(u32)
     crc32 is over the ORIGINAL bytes, so it checks the codec too.
  6. Each file also records its whole-file SHA-256; unpack/verify recompute
     it, so a restore is either bit-exact or it fails loudly.

Incremental backups: a store holds a chain of snapshots. `backup` appends new
packs plus a new manifest to an existing store; the manifest records the chunk
index entries it added, so the next run dedups against everything already
stored without re-reading it. Older snapshots are never rewritten.

The neural codec is an explicit stub (see NeuralCodec). It is off by default
because a learned image codec is lossy and the project goal is integrity.

Usage:
  python hybridstore.py pack   <input_dir> <store_file> [--filters]   new store (overwrites)
  python hybridstore.py backup <input_dir> <store_file> [--filters]   add a snapshot (creates if missing)

  --filters also tries a byte-delta filter (PCM audio, bitmaps) and an x86
  call/jump filter (programs) before zstd, kept only when strictly smaller.
  Off by default: without it, stores are byte-identical to earlier versions.

  --jpeg recompresses JPEG photos losslessly (JPEG XL's JPEG transcoding,
  needs `pip install imagecodecs`): typically 15-20% smaller, and unpack
  rebuilds the original file byte for byte. Also off by default.
  python hybridstore.py list   <store_file>
  python hybridstore.py unpack <store_file> <output_dir> [--snapshot N]
  python hybridstore.py verify <store_file>
"""
from __future__ import annotations

import argparse
import hashlib
import io
import os
import re
import struct
import sys
import threading
import time
import zlib
from collections import OrderedDict, deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

import numpy as np

try:
    import zstandard as zstd  # optional
except ImportError:  # pragma: no cover
    zstd = None

# --------------------------------------------------------------------------
# Binary layout
# --------------------------------------------------------------------------
STORE_MAGIC = b"HCSTORE1"           # 8-byte file signature (also ends every footer)
FOOTER = struct.Struct("<Q8s")      # manifest offset, magic
BLOCK_MAGIC = b"HCB"
HDR = struct.Struct("<3sBIII")      # 16 bytes
assert HDR.size == 16
MANIFEST_V2 = b"HCM2"               # snapshot manifests; v1 manifests have no magic

CODEC_RAW, CODEC_ZLIB, CODEC_ZSTD, CODEC_NEURAL = 0, 1, 2, 3
CODEC_DELTA, CODEC_BCJ = 4, 5       # reversible filter, then a zstd frame (see _try_filters)
CODEC_JPEG = 6                      # lossless JPEG -> JPEG XL transcode of a one-JPEG media pack
CODEC_MASK = 0x07
FLAG_MEDIA = 0x08                   # payload is media / already-compressed data
FLAG_MANIFEST = 0x10                # block holds a manifest
FLAG_DICT = 0x20                    # block holds the trained zstd dictionary
FLAG_USES_DICT = 0x40               # zstd payload was coded with the dictionary
CODEC_NAMES = {0: "raw", 1: "zlib", 2: "zstd", 3: "neural", 4: "delta", 5: "bcj", 6: "jpeg"}

SEGMENT = 8 << 20                   # streaming read size
WHOLE_MEDIA_MAX = 64 << 20          # media up to this size is stored as one object
HASH_PIECE = 1 << 20                # per-thread piece when hashing a large segment
PREP_MAX = 8 << 20                  # files up to this size are read+chunked in worker threads


class IntegrityError(Exception):
    pass


# --------------------------------------------------------------------------
# FastCDC chunker (gear hash, normalized chunking)
# --------------------------------------------------------------------------
def _gear_table() -> np.ndarray:
    # Deterministic 256 x 64-bit table derived from SHA-256, so chunk
    # boundaries are reproducible across machines and runs.
    vals = [int.from_bytes(hashlib.sha256(b"gear" + bytes([i])).digest()[:8], "little")
            for i in range(256)]
    return np.array(vals, dtype=np.uint64)


GEAR = _gear_table()


def _top_mask(bits: int) -> int:
    # Use the HIGH bits of the gear hash: with h = (h << 1) + G[b], bit k
    # depends on only the last k+1 bytes, so low bits are weak boundary tests.
    return ((1 << bits) - 1) << (64 - bits)


class FastCDC:
    """Content-defined chunker.

    The gear hash h_i = sum_{k=0..63} G[b_{i-k}] << k  (mod 2^64) is exactly
    what the classic rolling update h = (h << 1) + G[b] produces once 64 bytes
    have been seen; because of the shift it only depends on the last 64 bytes.
    That lets us compute it for every position with 64 vectorized numpy
    passes instead of a per-byte Python loop. Boundary selection then follows
    FastCDC normalized chunking: a stricter mask before the average size, a
    looser one after it, and hard min/max limits.

    Streaming: a boundary is only tested at least min_size (>= 64) bytes past
    the start of the current chunk, so its hash never needs bytes from before
    that chunk. Hashing a buffer that starts at a chunk boundary therefore
    gives exactly the same cuts as hashing the whole file at once.
    """

    def __init__(self, min_size=2048, avg_size=8192, max_size=65536, norm_level=2):
        assert min_size >= 64 and min_size < avg_size < max_size
        self.min_size, self.avg_size, self.max_size = min_size, avg_size, max_size
        bits = avg_size.bit_length() - 1
        self.mask_s = np.uint64(_top_mask(bits + norm_level))  # harder to match
        self.mask_l = np.uint64(_top_mask(bits - norm_level))  # easier to match

    @staticmethod
    def _gear_hash(buf) -> np.ndarray:
        """Gear hash at every position of buf (bytes before buf count as 0).
        Doubling: with H_m[i] = sum_{k<m} G[b_{i-k}] << k,
        H_2m[i] = H_m[i] + (H_m[i-m] << m), so 6 passes give H_64."""
        h = GEAR[np.frombuffer(buf, dtype=np.uint8)]
        t = np.empty_like(h)
        m = 1
        with np.errstate(over="ignore"):
            while m < 64:
                t[:m] = h[:m]
                np.left_shift(h[:-m], np.uint64(m), out=t[m:])
                np.add(t[m:], h[m:], out=t[m:])
                h, t = t, h
                m <<= 1
        return h

    def _hashes(self, data) -> np.ndarray:
        return self._gear_hash(data)

    def _candidates(self, data, pool=None) -> tuple[np.ndarray, np.ndarray]:
        """Positions whose hash passes the strict / loose mask. With a thread
        pool, large buffers are split into pieces (each re-reads the 63 bytes
        before it, so the result is identical); numpy releases the GIL."""
        n = len(data)

        def piece(p, q):
            s = max(0, p - 63)
            h = self._gear_hash(mv[s:q])[p - s:]
            cl = np.flatnonzero((h & self.mask_l) == 0)
            cs = cl[(h[cl] & self.mask_s) == 0]   # strict mask bits include the loose ones
            return cs + p, cl + p

        with memoryview(data) as mv:
            if pool is None or n < 2 * HASH_PIECE:
                return piece(0, n)
            parts = list(pool.map(lambda p: piece(p, min(p + HASH_PIECE, n)), range(0, n, HASH_PIECE)))
        return (np.concatenate([a for a, _ in parts]), np.concatenate([b for _, b in parts]))

    def _cuts(self, data, final: bool, pool=None) -> list[int]:
        """Cut points in `data` (which must start at a chunk boundary). With
        final=False, stop at the first chunk whose end could still depend on
        bytes not yet read."""
        n = len(data)
        if n == 0 or (not final and self.max_size > n):
            return []
        if n <= self.min_size:
            return [n]
        cand_s, cand_l = self._candidates(data, pool)
        cuts, start = [], 0
        while start < n:
            if not final and start + self.max_size > n:
                break
            if n - start <= self.min_size:
                cuts.append(n)
                break
            lo = start + self.min_size          # first eligible position
            mid = start + self.avg_size
            hi = min(start + self.max_size, n)
            # Region 1: [lo, mid) with the strict mask
            i = np.searchsorted(cand_s, lo)
            if i < len(cand_s) and cand_s[i] < min(mid, hi):
                cut = int(cand_s[i]) + 1
            else:
                # Region 2: [mid, hi) with the loose mask
                j = np.searchsorted(cand_l, min(mid, hi))
                if j < len(cand_l) and cand_l[j] < hi:
                    cut = int(cand_l[j]) + 1
                else:
                    cut = hi
            cuts.append(cut)
            start = cut
        return cuts

    def cut_points(self, data: bytes) -> list[int]:
        return self._cuts(data, final=True)

    def chunks(self, data: bytes):
        start = 0
        for end in self.cut_points(data):
            yield data[start:end]
            start = end

    def stream_chunks(self, f, segment: int = SEGMENT, pool=None):
        """Yield chunks from a binary file object, holding at most about
        segment + max_size bytes in memory. `pool` (optional) parallelises
        the hashing of each segment; never pass a pool from inside one of
        its own worker threads."""
        buf = bytearray()
        eof = False
        while not eof:
            data = f.read(segment)
            if data:
                buf += data
            else:
                eof = True
            start = 0
            for end in self._cuts(buf, final=eof, pool=pool):
                yield bytes(buf[start:end])
                start = end
            del buf[:start]


class _HashingReader:
    """Wraps a binary file; tracks SHA-256 and byte count of what was read."""

    def __init__(self, f):
        self.f, self.sha, self.size = f, hashlib.sha256(), 0

    def read(self, n=-1):
        d = self.f.read(n)
        self.sha.update(d)
        self.size += len(d)
        return d


# --------------------------------------------------------------------------
# Modality detection (done on the file's first bytes, BEFORE chunking)
# --------------------------------------------------------------------------
_MEDIA_MAGIC = [
    (b"\x89PNG\r\n\x1a\n", "png"), (b"\xff\xd8\xff", "jpeg"),
    (b"GIF87a", "gif"), (b"GIF89a", "gif"), (b"BM", "bmp"),
    (b"II*\x00", "tiff"), (b"MM\x00*", "tiff"),
    (b"PK\x03\x04", "zip"), (b"\x1f\x8b", "gzip"), (b"BZh", "bzip2"),
    (b"\xfd7zXZ\x00", "xz"), (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"\x28\xb5\x2f\xfd", "zstd"), (b"%PDF", "pdf"),
]


def detect_modality(data: bytes) -> str | None:
    """Return a media/container type name, or None for generic bytes.
    Only the first 16 bytes are needed."""
    if data[:4] == b"RIFF" and data[8:12] in (b"WEBP", b"WAVE", b"AVI "):
        return data[8:12].decode().strip().lower()
    if data[4:8] == b"ftyp":
        return "mp4"
    for magic, name in _MEDIA_MAGIC:
        if data.startswith(magic):
            return name
    return None


IMAGE_TYPES = {"png", "jpeg", "gif", "webp"}
# Detected, but usually uncompressed (PCM audio, bitmaps): route them like
# generic data so they get chunked and fully compressed. "BM" is also only a
# 2-byte magic, so treating it as media misrouted ordinary files.
UNCOMPRESSED_TYPES = {"wave", "bmp", "tiff"}


def media_kind(head: bytes) -> str | None:
    """Modality used for routing: None means chunk + compress normally."""
    kind = detect_modality(head)
    return None if kind in UNCOMPRESSED_TYPES else kind


def dhash64(data: bytes) -> int | None:
    """64-bit difference hash for near-duplicate detection (needs Pillow)."""
    try:
        from PIL import Image
        im = Image.open(io.BytesIO(data)).convert("L").resize((9, 8))
        px = np.asarray(im, dtype=np.int16)
        bits = (px[:, 1:] > px[:, :-1]).flatten()
        return int("".join("1" if b else "0" for b in bits), 2)
    except Exception:
        return None


# --------------------------------------------------------------------------
# Codecs
# --------------------------------------------------------------------------
def _delta_encode(data: bytes, stride: int) -> bytes:
    """Byte residual: out[i] = in[i] - in[i - stride] (mod 256). The first
    `stride` bytes are copied. Same length as the input, and reversible."""
    a = np.frombuffer(data, dtype=np.uint8)
    out = np.empty(len(a), dtype=np.uint8)
    out[:stride] = a[:stride]
    if len(a) > stride:
        out[stride:] = a[stride:] - a[:-stride]
    return out.tobytes()


def _delta_decode(data: bytes, stride: int) -> bytes:
    a = np.frombuffer(data, dtype=np.uint8)
    out = np.empty(len(a), dtype=np.uint8)
    for lane in range(min(stride, len(a))):
        # uint8 accumulation wraps mod 256, which is exactly the inverse of
        # _delta_encode, without an 8x int64 temporary.
        np.cumsum(a[lane::stride], dtype=np.uint8, out=out[lane::stride])
    return out.tobytes()


def _bcj_convert(data: bytes, encode: bool) -> bytes:
    """x86 call/jump filter (E8/E9 rel32). Encoding turns each relative
    displacement into an absolute one so calls to the same place look alike
    to the compressor; decoding subtracts the position again. Every E8/E9 is
    converted, so the transform is its own inverse up to the direction.

    An opcode is converted when it has 4 bytes after it, and scanning resumes
    5 bytes later. The conversion only changes those 4 skipped bytes, so the
    opcode positions can be found on the input up front (non-overlapping
    regex matches skip exactly the same way) and converted in one numpy pass.
    Same output as a byte-by-byte loop, far fewer Python steps."""
    pos = np.fromiter((m.start() for m in _BCJ_OP.finditer(data)), dtype=np.int64)
    if not len(pos):
        return bytes(data)
    b = np.frombuffer(data, dtype=np.uint8).copy()
    idx = pos[:, None] + np.arange(1, 5)
    rel = b[idx].copy().view("<u4").ravel()
    adj = (pos + 5).astype(np.uint32)
    with np.errstate(over="ignore"):
        val = rel + adj if encode else rel - adj
    b[idx] = val.astype("<u4").view(np.uint8).reshape(-1, 4)
    return b.tobytes()


_BCJ_OP = re.compile(rb"[\xe8\xe9]....", re.S)


def _bcj_likely(sample: bytes) -> bool:
    """True when an x86 filter is worth probing. Text and random bytes have
    almost no E8/E9, so they skip the scan."""
    if sample[:2] == b"MZ" or sample[:4] == b"\x7fELF":
        return True
    a = np.frombuffer(sample[:65536], dtype=np.uint8)
    if len(a) < 64:
        return False
    return int(np.count_nonzero((a == 0xE8) | (a == 0xE9))) >= max(8, len(a) // 48)


def _zstd_bounded(dec, payload: bytes, olen: int, off: int) -> bytes:
    """Decompress one zstd frame without ever producing more than `olen`
    bytes. max_output_size alone is not enough: python-zstandard ignores it
    when the frame header records a content size and allocates that size
    instead, so a tiny crafted block could otherwise expand to gigabytes
    before the length check. Frames written by this tool always record
    their size, so it must equal the block header's orig_len."""
    size = zstd.frame_content_size(payload)
    if size != -1 and size != olen:
        raise IntegrityError(f"zstd frame size {size} does not match block header at {off}")
    return dec.decompress(payload, max_output_size=olen)


def _zlib_bounded(payload: bytes, olen: int, off: int) -> bytes:
    """zlib.decompress has no output limit; stop one byte past `olen`."""
    d = zlib.decompressobj()
    data = d.decompress(payload, olen + 1)
    if len(data) > olen or not d.eof or d.unconsumed_tail:
        raise IntegrityError(f"zlib block at {off} does not match its header")
    return data


# Lossless JPEG recompression. libjxl (through the optional `imagecodecs`
# package) re-codes a JPEG's own DCT coefficients with a stronger entropy
# coder and keeps everything else (markers, EXIF, padding, trailing bytes) as
# reconstruction data, so the exact original file comes back. Nothing is
# decoded to pixels and nothing is re-quantised: it is not a lossy re-encode.
#
# Decoding has to allocate for the image's coefficients (about 3-4 bytes per
# pixel), which a crafted block could make huge while staying tiny. So the
# decoder refuses images with more than JPEG_MAX_PIXELS pixels or more than
# JPEG_PIXELS_PER_BYTE pixels per byte of the JPEG it claims to rebuild, and
# the writer only transcodes JPEGs inside the same limits (others are stored
# as before). Real photos are about 2-20 pixels per byte; a flat grey 64 MP
# JPEG at quality 50 is about 170.
JPEG_MAX_PIXELS = 1 << 27           # ~134 megapixels, ~450 MB to decode
JPEG_PIXELS_PER_BYTE = 256
JPEG_MAX_BYTES = WHOLE_MEDIA_MAX    # only whole-file media is transcoded

_jxl = None


def _jxl_codec():
    """imagecodecs with JPEG XL support, or None. Imported on first use so
    the store works without it unless --jpeg is used or a store has JPEG
    blocks."""
    global _jxl
    if _jxl is None:
        try:
            import imagecodecs
            _jxl = imagecodecs if imagecodecs.JPEGXL.available else False
        except Exception:
            _jxl = False
    return _jxl or None


def jpeg_recompress_available() -> bool:
    return _jxl_codec() is not None


def _jpeg_dims(data: bytes) -> tuple[int, int] | None:
    """(width, height) from a baseline/progressive Huffman JPEG's SOF marker,
    or None when the stream is not one libjxl can transcode (arithmetic
    coding, lossless/hierarchical modes, malformed markers)."""
    if data[:2] != b"\xff\xd8":
        return None
    i, n = 2, len(data)
    while i + 4 <= n:
        if data[i] != 0xFF:
            return None
        m = data[i + 1]
        if m == 0xFF:                      # fill byte
            i += 1
            continue
        if m in (0x01,) or 0xD0 <= m <= 0xD7:
            i += 2
            continue
        seg = (data[i + 2] << 8) | data[i + 3]
        if seg < 2:
            return None
        if m in (0xC0, 0xC1, 0xC2):
            if i + 9 > n:
                return None
            h = (data[i + 5] << 8) | data[i + 6]
            w = (data[i + 7] << 8) | data[i + 8]
            return (w, h) if w and h else None
        if 0xC3 <= m <= 0xCF and m not in (0xC4, 0xC8, 0xCC):
            return None                    # lossless / hierarchical / arithmetic
        if m in (0xD9, 0xDA):              # EOI or scan before any frame header
            return None
        i += 2 + seg
    return None


def _jpeg_pixels_ok(w: int, h: int, jpeg_len: int) -> bool:
    px = w * h
    return 0 < px <= JPEG_MAX_PIXELS and px <= JPEG_PIXELS_PER_BYTE * jpeg_len


def _jpeg_encode(jpeg: bytes) -> bytes | None:
    """JPEG XL transcode of `jpeg`, or None when it is not possible, not
    within the decoder's limits, or does not rebuild the exact input."""
    ic = _jxl_codec()
    if ic is None or not 0 < len(jpeg) <= JPEG_MAX_BYTES:
        return None
    dims = _jpeg_dims(jpeg)
    if dims is None or not _jpeg_pixels_ok(*dims, len(jpeg)):
        return None
    try:
        out = ic.jpegxl_encode_jpeg(jpeg)
        _jxl_check(ic, out, len(jpeg), 0)
        back = ic.jpegxl_decode_jpeg(out, out=bytearray(len(jpeg)))
    except Exception:
        return None
    return out if bytes(back) == jpeg else None


def _jxl_check(ic, payload: bytes, jpeg_len: int, off: int):
    """Header checks done before any JPEG XL decode (see the limits above)."""
    try:
        info = ic.jpegxl_info(payload)
    except Exception as e:
        raise IntegrityError(f"jpeg block at {off} is not valid JPEG XL: {e}") from e
    shape = info.get("shape") or ()
    if len(shape) < 2 or info.get("frames") != 1 or info.get("animation"):
        raise IntegrityError(f"jpeg block at {off} has an unexpected layout")
    if not _jpeg_pixels_ok(int(shape[1]), int(shape[0]), jpeg_len):
        raise IntegrityError(f"jpeg block at {off} claims {shape[1]}x{shape[0]} pixels; over the limit")


def _jpeg_decode(payload: bytes, olen: int, off: int) -> bytes:
    """Rebuild the one-JPEG pack (count, length, JPEG) a CODEC_JPEG block
    stores. Output is written into an olen-sized buffer and libjxl stops if
    it would need more."""
    ic = _jxl_codec()
    if ic is None:
        raise IntegrityError("store has JPEG-recompressed blocks; install imagecodecs to read it "
                             "(pip install imagecodecs)")
    jlen = olen - 8
    if not 0 < jlen <= JPEG_MAX_BYTES:
        raise IntegrityError(f"jpeg block at {off} has a bad length ({olen})")
    _jxl_check(ic, payload, jlen, off)
    try:
        # numthreads=0: all cores for one image (restores run one block at a
        # time); the output bytes do not depend on it and are CRC-checked.
        jpeg = ic.jpegxl_decode_jpeg(payload, numthreads=0, out=bytearray(jlen))
    except Exception as e:
        raise IntegrityError(f"jpeg block at {off} does not decode: {e}") from e
    return struct.pack("<II", 1, len(jpeg)) + bytes(jpeg)


class NeuralCodec:
    """STUB. A learned image codec (e.g. a CompressAI scale-hyperprior model)
    would plug in here. It is deliberately not implemented: such codecs are
    lossy, need PyTorch + model weights, and cannot satisfy the bit-exact
    round-trip this store guarantees. A real integration would have to store
    either the original or a lossless residual next to the latents."""

    enabled = False

    def encode(self, data: bytes) -> bytes:
        raise NotImplementedError("neural codec is a stub; see class docstring")

    def decode(self, payload: bytes, orig_len: int) -> bytes:
        raise NotImplementedError("neural codec is a stub; see class docstring")


class BlockCodec:
    def __init__(self, zstd_level=19, zlib_level: int | None = None, media_zstd_level=3,
                 filters: bool = False, jpeg: bool = False):
        """Default: one zstd pass. zlib_level adds zlib as a second candidate
        (it almost never beats zstd at 19 and costs ~3x zstd-19's time on top);
        without zstandard installed, zlib-9 is used. Media blocks are only
        probed with a fast zstd level, since they are almost always
        incompressible. encode() is safe to call from several threads: each
        thread gets its own compressor objects.

        filters=True also tries reversible byte-delta and x86 call/jump
        filters on generic packs (see _try_filters). Off by default so stores
        written without it stay byte-identical to earlier versions; readers
        always understand both filter codecs.

        jpeg=True also tries lossless JPEG XL transcoding on media blocks
        that hold one JPEG file (see _jpeg_encode); needs imagecodecs to
        write and to read such blocks back."""
        self.zstd_level = zstd_level
        self.filters = filters
        if jpeg and not jpeg_recompress_available():
            raise IntegrityError("--jpeg needs the imagecodecs package with JPEG XL support "
                                 "(pip install imagecodecs)")
        self.jpeg = jpeg
        self.media_zstd_level = media_zstd_level
        self.zlib_level = zlib_level if zlib_level is not None else (9 if zstd is None else None)
        self.zd = zstd.ZstdDecompressor() if zstd else None
        self._dict = self.zd_dict = None
        self._tls = threading.local()
        self.neural = NeuralCodec()

    def _compressors(self):
        c = getattr(self._tls, "c", None)
        if c is None or c[3] is not self._dict:
            zc = zstd.ZstdCompressor(level=self.zstd_level) if zstd else None
            zm = zstd.ZstdCompressor(level=self.media_zstd_level) if zstd else None
            zdc = zstd.ZstdCompressor(level=self.zstd_level, dict_data=self._dict) if self._dict else None
            c = self._tls.c = (zc, zm, zdc, self._dict)
        return c

    def set_dictionary(self, dict_bytes: bytes):
        """Small chunks lose the cross-chunk context a whole-stream compressor
        sees. A shared zstd dictionary trained on sample chunks restores much
        of it while keeping every chunk independently decodable."""
        if zstd is None:
            raise IntegrityError("store uses a zstd dictionary but zstandard is not installed")
        d = zstd.ZstdCompressionDict(dict_bytes)
        d.precompute_compress(level=self.zstd_level)
        self._dict = d
        self.zd_dict = zstd.ZstdDecompressor(dict_data=d)

    def encode(self, data: bytes, flags: int = 0) -> tuple[bytes, dict]:
        """Return (header + payload, info). Picks the smallest candidate and
        falls back to raw unless compression is strictly smaller."""
        best_codec, best = CODEC_RAW, data
        zc, zm, zdc, _ = self._compressors()
        candidates = []
        if flags & FLAG_MEDIA:
            if zm:
                candidates.append((CODEC_ZSTD, lambda: zm.compress(data)))
            else:
                candidates.append((CODEC_ZLIB, lambda: zlib.compress(data, 1)))
        else:
            if self.zlib_level is not None:
                candidates.append((CODEC_ZLIB, lambda: zlib.compress(data, self.zlib_level)))
            if zc:
                candidates.append((CODEC_ZSTD, lambda: zc.compress(data)))
            if zdc and not flags & (FLAG_MANIFEST | FLAG_DICT):
                candidates.append((CODEC_ZSTD | FLAG_USES_DICT, lambda: zdc.compress(data)))
        for codec, fn in candidates:
            out = fn()
            if len(out) < len(best):
                best_codec, best = codec, out
        # Reversible filters, then zstd. Tried only for generic packs: media is
        # already compressed and manifests/dictionaries stay plain. Kept only
        # when strictly smaller than `best`.
        if self.filters and zc and not (flags & (FLAG_MEDIA | FLAG_MANIFEST | FLAG_DICT)) and len(data) >= 4096:
            filtered = self._try_filters(data, len(best))
            if filtered is not None:
                best_codec, best = filtered
        if self.jpeg and flags & FLAG_MEDIA and not flags & (FLAG_MANIFEST | FLAG_DICT):
            jpeg = _single_jpeg(data)
            if jpeg is not None:
                out = _jpeg_encode(jpeg)
                if out is not None and len(out) < len(best):
                    best_codec, best = CODEC_JPEG, out
        crc = zlib.crc32(data) & 0xFFFFFFFF
        hdr = HDR.pack(BLOCK_MAGIC, flags | best_codec, len(data), len(best), crc)
        return hdr + best, {"codec": best_codec & CODEC_MASK, "dict": bool(best_codec & FLAG_USES_DICT),
                            "raw_fallback": best_codec == CODEC_RAW}

    def _try_filters(self, data: bytes, plain_size: int) -> tuple[int, bytes] | None:
        """Probe a byte-delta (strides 1..4) and, for x86-like data, the
        call/jump filter. The probe is zstd level 1 on at most 256 KiB; the
        winner is compressed at the real level and kept only when it beats
        the plain candidate. Returns (codec, payload) or None."""
        zc = self._compressors()[0]
        if zc is None or zstd is None:
            return None
        probe = getattr(self._tls, "probe", None)
        if probe is None:
            probe = self._tls.probe = zstd.ZstdCompressor(level=1)
        sample = data if len(data) <= (256 << 10) else data[:256 << 10]
        try:
            base = len(probe.compress(sample))
        except Exception:
            return None
        best: tuple[int, str, int] | None = None

        def consider(kind: str, stride: int, buf: bytes):
            nonlocal best
            try:
                gain = base - len(probe.compress(buf))
            except Exception:
                return
            if best is None or gain > best[0]:
                best = (gain, kind, stride)

        for stride in (1, 2, 3, 4):
            consider("delta", stride, _delta_encode(sample, stride))
        if _bcj_likely(sample):
            consider("bcj", 0, _bcj_convert(sample, True))
        if best is None or best[0] < max(32, base // 50):
            return None
        try:
            if best[1] == "delta":
                out = bytes([best[2]]) + zc.compress(_delta_encode(data, best[2]))
                codec = CODEC_DELTA
            else:
                out = zc.compress(_bcj_convert(data, True))
                codec = CODEC_BCJ
        except Exception:
            return None
        if len(out) < plain_size:
            return codec, out
        return None

    def decode_block(self, hdr: bytes, payload: bytes, off: int) -> tuple[bytes, int]:
        """Decode one block given its 16 header bytes and payload."""
        magic, flags, olen, slen, crc = HDR.unpack(hdr)
        if magic != BLOCK_MAGIC:
            raise IntegrityError(f"bad block magic at {off}")
        if len(payload) != slen:
            raise IntegrityError(f"truncated payload at {off}")
        codec = flags & CODEC_MASK
        try:
            if codec == CODEC_RAW:
                data = payload
            elif codec == CODEC_ZLIB:
                data = _zlib_bounded(payload, olen, off)
            elif codec == CODEC_ZSTD:
                if not self.zd:
                    raise IntegrityError("zstd block but zstandard not installed")
                dec = self.zd
                if flags & FLAG_USES_DICT:
                    if not self.zd_dict:
                        raise IntegrityError(f"dictionary block missing for {off}")
                    dec = self.zd_dict
                data = _zstd_bounded(dec, payload, olen, off)
            elif codec == CODEC_DELTA:
                if not self.zd:
                    raise IntegrityError("delta block but zstandard not installed")
                if not payload:
                    raise IntegrityError(f"delta block at {off} is empty")
                stride = payload[0]
                if not 1 <= stride <= 8:
                    raise IntegrityError(f"delta block at {off} has a bad stride ({stride})")
                data = _delta_decode(_zstd_bounded(self.zd, payload[1:], olen, off), stride)
            elif codec == CODEC_BCJ:
                if not self.zd:
                    raise IntegrityError("bcj block but zstandard not installed")
                data = _bcj_convert(_zstd_bounded(self.zd, payload, olen, off), False)
            elif codec == CODEC_JPEG:
                if not flags & FLAG_MEDIA:
                    raise IntegrityError(f"jpeg block at {off} is not a media block")
                data = _jpeg_decode(payload, olen, off)
            elif codec == CODEC_NEURAL:
                data = self.neural.decode(payload, olen)
            else:
                raise IntegrityError(f"unknown codec {codec} at {off}")
        except IntegrityError:
            raise
        except Exception as e:
            raise IntegrityError(f"decode failed at {off}: {e}") from e
        if len(data) != olen or (zlib.crc32(data) & 0xFFFFFFFF) != crc:
            raise IntegrityError(f"CRC/length mismatch in block at {off}")
        return data, flags

    def decode_at(self, buf, off: int) -> tuple[bytes, int, int]:
        """Decode the block at `off` in an in-memory buffer.
        Returns (data, flags, next_offset)."""
        if off + HDR.size > len(buf):
            raise IntegrityError(f"truncated header at {off}")
        slen = HDR.unpack_from(buf, off)[3]
        p0 = off + HDR.size
        if p0 + slen > len(buf):
            raise IntegrityError(f"truncated payload at {off}")
        data, flags = self.decode_block(bytes(buf[off:p0]), bytes(buf[p0:p0 + slen]), off)
        return data, flags, p0 + slen


# --------------------------------------------------------------------------
# Store layout
#
# Store file:  STORE_MAGIC | [dict block] | snapshot 1 | snapshot 2 | ...
# Snapshot:    pack blocks ... | manifest block | footer(manifest offset, STORE_MAGIC)
# The newest footer is the last 16 bytes of the file. Earlier footers stay in
# place (16 unused bytes each), so an interrupted append can be recovered by
# scanning back to the last complete one.
#
# A "pack" is one 16-byte-header block whose (decoded) payload is
#     u32 count | count x u32 chunk lengths | chunk bytes ...
# A chunk is addressed by an 8-byte pointer: (pack_id << 20) | index_in_pack.
# Pack ids are global across all snapshots in the store.
#
# v2 manifest payload:
#     'HCM2' | u64 prev_manifest_offset (0 = first) | u64 unix time
#     | u16 len + label (utf-8)
#     | u32 first_pack_id | u32 n_new_packs | n x u64 pack offsets
#     | u32 n_index | n x 32-byte digest | n x u64 pointer   (chunks added here)
#     | u32 n_files | per file: u16 len + path (utf-8, '/' separated)
#                               | u64 size | 32-byte sha256 | u32 n | n x u64 ptr
# v1 manifests (older stores) start directly with u32 n_packs and have no
# index; appending to one rebuilds the index by hashing its chunks once.
# --------------------------------------------------------------------------
PTR_SHIFT = 20
PTR_IDX_MASK = (1 << PTR_SHIFT) - 1


@dataclass
class FileEntry:
    path: str
    size: int
    sha256: bytes
    pointers: list[int] = field(default_factory=list)  # 8-byte chunk pointers


@dataclass
class Snapshot:
    offset: int                 # manifest block offset
    version: int
    prev: int
    created: int
    label: str
    first_pack: int
    packs: list[int]            # offsets of packs added by this snapshot
    entries: list[FileEntry]
    index_digests: bytes = b""  # 32 * n
    index_ptrs: list[int] = field(default_factory=list)
    block_end: int = 0          # end of the manifest block (footer follows)

    @property
    def input_bytes(self) -> int:
        return sum(e.size for e in self.entries)


@dataclass
class Stats:
    files: int = 0
    input_bytes: int = 0
    chunks_total: int = 0
    chunks_unique: int = 0
    dedup_bytes: int = 0
    media_files: int = 0
    packs: int = 0
    raw_fallback_blocks: int = 0
    raw_fallback_bytes: int = 0
    codec_counts: dict = field(default_factory=lambda: {n: 0 for n in CODEC_NAMES.values()})
    near_dup_images: int = 0
    dict_blocks: int = 0
    dict_bytes: int = 0
    store_bytes: int = 0
    manifest_bytes: int = 0
    snapshot: int = 1           # 1-based number of the snapshot just written
    added_bytes: int = 0        # bytes this run added to the store file


def _encode_pack(chunks: list[bytes]) -> bytes:
    return struct.pack(f"<I{len(chunks)}I", len(chunks), *map(len, chunks)) + b"".join(chunks)


def _single_jpeg(payload: bytes) -> bytes | None:
    """The JPEG inside a one-chunk pack payload, else None."""
    if len(payload) > 11 and payload[:4] == b"\x01\x00\x00\x00" and payload[8:11] == b"\xff\xd8\xff":
        if struct.unpack_from("<I", payload, 4)[0] == len(payload) - 8:
            return payload[8:]
    return None


def _decode_pack(payload: bytes) -> list[bytes]:
    try:
        (n,) = struct.unpack_from("<I", payload)
        lens = struct.unpack_from(f"<{n}I", payload, 4)
    except struct.error as e:
        raise IntegrityError(f"corrupt pack table: {e}") from e
    off, out = 4 + 4 * n, []
    for ln in lens:
        out.append(payload[off:off + ln]); off += ln
    if off != len(payload):
        raise IntegrityError("pack length table does not match payload")
    return out


def _norm_path(rel: str) -> str:
    return rel.replace(os.sep, "/") if os.sep != "/" else rel


_WIN_DEVICES = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
                *(f"{d}{i}" for d in ("COM", "LPT") for i in (*"123456789", "\u00b9", "\u00b2", "\u00b3"))}


def _safe_parts(path: str) -> list[str]:
    """Split a manifest path on / or \\ and reject anything that could escape
    the output directory or, on Windows, open a device or alias another name:
    drive letters and streams (':'), device names such as CON or nul.txt,
    and names ending in a dot or space (Windows silently strips those)."""
    parts = re.split(r"[\\/]", path)
    bad = not parts or any(p in ("", ".", "..") or "\0" in p for p in parts)
    if not bad and os.name == "nt":
        bad = any(":" in p or p[-1] in ". " or p.split(".")[0].rstrip(" ").upper() in _WIN_DEVICES
                  for p in parts)
    if bad:
        raise IntegrityError(f"unsafe path in manifest: {path!r}")
    return parts


def _is_junction(path: str) -> bool:
    """True for a Windows junction (mount-point reparse point); os.walk
    can follow those (depending on the Python version) though it skips
    symlinked folders."""
    try:
        return getattr(os.lstat(path), "st_reparse_tag", 0) == 0xA0000003
    except OSError:
        return False


class StoreWriter:
    """Writes a new store, or (append=True) adds a snapshot to an existing one.

    A new store is written to '<path>.hcs-partial' and renamed over `path`
    only after its footer is on disk, so a failed or interrupted `pack`
    never destroys an existing store at that path."""

    def __init__(self, path: str, chunker: FastCDC | None = None, codec: BlockCodec | None = None,
                 pack_target: int = 1 << 20, near_dup_hamming: int = 6,
                 append: bool = False, label: str = "", workers: int | None = None,
                 max_pending_bytes: int = 256 << 20):
        """workers: threads for reading/chunking small files, hashing large
        ones and compressing packs (default: CPU count, max 16; 1 = no
        threads). Output is byte-identical whatever the worker count, except
        for the manifest timestamp."""
        self.path = path
        self.chunker = chunker or FastCDC()
        self.codec = codec or BlockCodec()
        self.pack_target = pack_target
        self.label = label
        self.index: dict[bytes, int] = {}      # raw 32-byte digest -> pointer
        self.new_index: list[tuple[bytes, int]] = []
        self.pack_offsets: list[int] = []      # pack_id -> file offset
        self.prev_manifest = 0
        self.has_dict = False
        self.stats = Stats()
        self.recovered_bytes = 0               # tail bytes dropped from an interrupted write
        if append and os.path.exists(path) and os.path.getsize(path) > 0:
            with StoreReader(path, codec=self.codec, load_index=True) as r:
                self.pack_offsets = list(r.pack_offsets)
                self.index = r.index
                self.prev_manifest = r.snapshots[-1].offset
                self.has_dict = r.has_dict
                self.stats.snapshot = len(r.snapshots) + 1
                end = r.end
                self.recovered_bytes = r.file_size - r.end
            self.f = open(path, "r+b")
            self.f.truncate(end)
            self.f.seek(end)
            self.pos = self.start = end
            self.created = False
        else:
            self.tmp_path = path + ".hcs-partial"
            self.f = open(self.tmp_path, "wb")
            self.f.write(STORE_MAGIC)
            self.pos = self.start = len(STORE_MAGIC)
            self.created = True
        self.first_new_pack = len(self.pack_offsets)
        self.next_pack = len(self.pack_offsets)  # id of the pack being filled
        self.open_pack: list[bytes] = []
        self.open_pack_bytes = 0
        self.open_flags = 0
        self.entries: list[FileEntry] = []
        self.image_hashes: list[int] = []
        self.near_dup_hamming = near_dup_hamming
        if workers is None:
            workers = min(os.cpu_count() or 1, 16)
        self.workers = max(1, workers)
        self.pool = ThreadPoolExecutor(self.workers, thread_name_prefix="hcs") if self.workers > 1 else None
        self.pending: deque = deque()            # (future, payload_len) in pack-id order
        self.pending_bytes = 0
        self.max_pending_bytes = max_pending_bytes

    # ---- packs ----
    def _write_block(self, block: bytes, info: dict, payload_len: int):
        self.pack_offsets.append(self.pos)
        self.f.write(block)
        self.pos += len(block)
        st = self.stats
        st.packs += 1
        st.codec_counts[CODEC_NAMES[info["codec"]]] += 1
        st.dict_blocks += info["dict"]
        if info["raw_fallback"]:
            st.raw_fallback_blocks += 1
            st.raw_fallback_bytes += payload_len

    def _write_next(self):
        fut, n = self.pending.popleft()
        self.pending_bytes -= n
        self._write_block(*fut.result(), n)

    def _drain(self):
        """Write every pack still being compressed, in order."""
        while self.pending:
            self._write_next()

    def _flush(self):
        """Close the open pack: compress it (on the pool when there is one)
        and queue it for writing. Packs are always written in id order."""
        if not self.open_pack:
            return
        payload = _encode_pack(self.open_pack)
        flags = self.open_flags
        self.open_pack, self.open_pack_bytes = [], 0
        self.next_pack += 1
        if self.pool is None:
            self._write_block(*self.codec.encode(payload, flags), len(payload))
            return
        self.pending.append((self.pool.submit(self.codec.encode, payload, flags), len(payload)))
        self.pending_bytes += len(payload)
        while self.pending and (self.pending[0][0].done() or self.pending_bytes > self.max_pending_bytes
                                or len(self.pending) > 4 * self.workers):
            self._write_next()

    def _put(self, data: bytes, flags: int = 0, alone: bool = False, digest: bytes | None = None) -> int:
        if digest is None:
            digest = hashlib.sha256(data).digest()
        self.stats.chunks_total += 1
        ptr = self.index.get(digest)
        if ptr is not None:
            self.stats.dedup_bytes += len(data)
            return ptr
        if self.open_pack and (alone or flags != self.open_flags):
            self._flush()                  # media never shares a pack with other data
        self.open_flags = flags
        ptr = (self.next_pack << PTR_SHIFT) | len(self.open_pack)
        self.open_pack.append(data)
        self.open_pack_bytes += len(data)
        if alone or self.open_pack_bytes >= self.pack_target or len(self.open_pack) >= PTR_IDX_MASK:
            self._flush()
        self.index[digest] = ptr
        self.new_index.append((digest, ptr))
        self.stats.chunks_unique += 1
        return ptr

    # ---- ingest ----
    def add_stream(self, rel_path: str, f):
        """Add one file from a seekable binary file object."""
        st = self.stats
        head = f.read(16)
        f.seek(0, os.SEEK_END)
        size = f.tell()
        f.seek(0)
        kind = media_kind(head)
        if size <= PREP_MAX:
            self._add_prepared(rel_path, self._prepare_bytes(f.read()))
            return
        hr = _HashingReader(f)
        entry = FileEntry(_norm_path(rel_path), 0, b"")
        if kind is not None and size <= WHOLE_MEDIA_MAX:
            st.media_files += 1
            data = hr.read()
            self._note_image(kind, dhash64(data) if kind in IMAGE_TYPES else None)
            entry.pointers.append(self._put(data, FLAG_MEDIA, alone=True))
        else:
            flags = 0
            if kind is not None:
                st.media_files += 1
                flags = FLAG_MEDIA
            for chunk in self.chunker.stream_chunks(hr, pool=self.pool):
                entry.pointers.append(self._put(chunk, flags))
        entry.size, entry.sha256 = hr.size, hr.sha.digest()
        st.files += 1
        st.input_bytes += hr.size
        self.entries.append(entry)

    def _note_image(self, kind, h):
        if h is not None:
            if any(bin(h ^ o).count("1") <= self.near_dup_hamming for o in self.image_hashes):
                self.stats.near_dup_images += 1   # reported only; see README
            self.image_hashes.append(h)

    def _prepare_bytes(self, data: bytes):
        """Everything per-file that does not touch writer state: routing,
        chunking and hashing. Safe to run in a worker thread."""
        kind = media_kind(data[:16])
        sha = hashlib.sha256(data).digest()
        if kind is not None:
            dh = dhash64(data) if kind in IMAGE_TYPES else None
            return kind, len(data), sha, [data], [sha], dh
        chunks = list(self.chunker.chunks(data))
        return kind, len(data), sha, chunks, [hashlib.sha256(c).digest() for c in chunks], None

    def _prepare_path(self, full: str):
        """Read and prepare a small file, or return None for one that should
        be streamed (large, or grew past PREP_MAX)."""
        if os.path.getsize(full) > PREP_MAX:
            return None
        with open(full, "rb") as fh:
            data = fh.read(PREP_MAX + 1)
        return None if len(data) > PREP_MAX else self._prepare_bytes(data)

    def _add_prepared(self, rel_path: str, prep):
        kind, size, sha, chunks, digests, dh = prep
        st = self.stats
        entry = FileEntry(_norm_path(rel_path), size, sha)
        if kind is not None:
            st.media_files += 1
            self._note_image(kind, dh)
            entry.pointers.append(self._put(chunks[0], FLAG_MEDIA, alone=True, digest=digests[0]))
        else:
            for c, d in zip(chunks, digests):
                entry.pointers.append(self._put(c, 0, digest=d))
        st.files += 1
        st.input_bytes += size
        self.entries.append(entry)

    def add_file(self, rel_path: str, data: bytes):
        self.add_stream(rel_path, io.BytesIO(data))

    def train_dictionary(self, samples: list[bytes], dict_size: int = 112 * 1024):
        """Train a zstd dictionary and store it as the first block. Only
        possible on a new, still-empty store."""
        if not self.created or self.pos != len(STORE_MAGIC):
            return False
        if not zstd or len(samples) < 8 or sum(map(len, samples)) < 8 * dict_size:
            return False
        try:
            d = zstd.train_dictionary(dict_size, samples).as_bytes()
        except Exception:
            return False
        block, _ = self.codec.encode(d, FLAG_DICT)
        self.f.write(block)
        self.pos += len(block)
        self.codec.set_dictionary(d)
        self.has_dict = True
        self.stats.dict_bytes = len(block)
        return True

    @staticmethod
    def _walk(root: str):
        for dirpath, dirnames, filenames in os.walk(root):
            # Like symlinked folders, Windows junctions are not followed: they
            # can point outside the tree or back into it (an endless walk).
            dirnames[:] = [d for d in dirnames if not _is_junction(os.path.join(dirpath, d))]
            dirnames.sort()
            for name in sorted(filenames):
                full = os.path.join(dirpath, name)
                if not os.path.islink(full) and os.path.isfile(full):
                    yield full

    def add_tree(self, root: str, use_dictionary: bool | None = None, sample_budget: int = 8 << 20):
        # A dictionary pays off when chunks are compressed alone; with large
        # solid packs it mostly costs its own size, so default to it only then.
        if use_dictionary is None:
            use_dictionary = self.pack_target <= 64 * 1024
        if not self.label:
            self.label = os.path.abspath(root)
        # Never read the store being written (or its partial file) as input,
        # e.g. `backup docs docs/backup.hcs`.
        own = {os.path.normcase(os.path.realpath(p)) for p in (self.path, getattr(self, "tmp_path", None)) if p}
        files = [f for f in self._walk(root) if os.path.normcase(os.path.realpath(f)) not in own]
        if use_dictionary and self.created and self.pos == len(STORE_MAGIC):
            seen, samples, budget = set(), [], sample_budget
            for full in files:
                with open(full, "rb") as fh:
                    if media_kind(fh.read(16)) is not None:
                        continue
                    fh.seek(0)
                    for c in self.chunker.stream_chunks(fh, pool=self.pool):
                        k = hashlib.sha256(c).digest()
                        if k not in seen:
                            seen.add(k); samples.append(c); budget -= len(c)
                        if budget <= 0:
                            break
                if budget <= 0:
                    break
            self.train_dictionary(samples)
        for full, prep in self._prepared(files):
            rel = os.path.relpath(full, root)
            if prep is not None:
                self._add_prepared(rel, prep)
            else:
                with open(full, "rb") as fh:
                    self.add_stream(rel, fh)

    def _prepared(self, files):
        """Yield (path, prepared-or-None) in input order. With a pool, small
        files are read, chunked and hashed ahead in worker threads (bounded
        look-ahead, so memory stays around 4 x workers x PREP_MAX at worst)."""
        if self.pool is None:
            for full in files:
                yield full, None
            return
        ahead: deque = deque()
        it = iter(files)
        limit = 4 * self.workers
        try:
            for full in it:
                ahead.append((full, self.pool.submit(self._prepare_path, full)))
                if len(ahead) >= limit:
                    break
            while ahead:
                full, fut = ahead.popleft()
                nxt = next(it, None)
                if nxt is not None:
                    ahead.append((nxt, self.pool.submit(self._prepare_path, nxt)))
                yield full, fut.result()
        finally:
            for _, fut in ahead:
                fut.cancel()

    def _shutdown(self):
        if self.pool is not None:
            for fut, _ in self.pending:
                fut.cancel()
            self.pool.shutdown(wait=True)
            self.pool = None
        self.pending.clear()
        self.pending_bytes = 0

    def close(self) -> Stats:
        try:
            self._flush()
            self._drain()
        finally:
            self._shutdown()
        new_packs = self.pack_offsets[self.first_new_pack:]
        label = self.label.encode("utf-8")[:65535]
        digests = b"".join(d for d, _ in self.new_index)
        ptrs = np.asarray([p for _, p in self.new_index], dtype="<u8").tobytes()
        parts = [MANIFEST_V2,
                 struct.pack("<QQH", self.prev_manifest, int(time.time()), len(label)), label,
                 struct.pack("<II", self.first_new_pack, len(new_packs)),
                 np.asarray(new_packs, dtype="<u8").tobytes(),
                 struct.pack("<I", len(self.new_index)), digests, ptrs,
                 struct.pack("<I", len(self.entries))]
        for e in self.entries:
            p = e.path.encode("utf-8")
            parts.append(struct.pack("<H", len(p)) + p)
            parts.append(struct.pack("<Q32sI", e.size, e.sha256, len(e.pointers)))
            parts.append(np.asarray(e.pointers, dtype="<u8").tobytes())
        manifest = b"".join(parts)
        block, _ = self.codec.encode(manifest, FLAG_MANIFEST)
        moff = self.pos
        self.f.write(block)
        self.pos += len(block)
        # Make sure packs + manifest are on disk before the footer that
        # publishes them; a crash before this point leaves the old footer valid.
        self.f.flush(); os.fsync(self.f.fileno())
        self.f.write(FOOTER.pack(moff, STORE_MAGIC))
        self.pos += FOOTER.size
        self.f.flush(); os.fsync(self.f.fileno())
        self.f.close()
        if self.created:
            os.replace(self.tmp_path, self.path)
            _fsync_dir(os.path.dirname(os.path.abspath(self.path)))
        self.stats.manifest_bytes = len(block)
        self.stats.store_bytes = self.pos
        self.stats.added_bytes = self.pos - self.start + (len(STORE_MAGIC) if self.created else 0)
        return self.stats

    def abort(self):
        """Discard everything written by this run."""
        self._shutdown()
        try:
            if self.created:
                self.f.close()
                os.remove(self.tmp_path)
            else:
                self.f.truncate(self.start)
                self.f.close()
        except OSError:
            pass


def _fsync_dir(path: str):
    """Make a rename durable (POSIX); a no-op where folders cannot be opened."""
    if os.name == "nt":
        return
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


class StoreReader:
    """Reads blocks from disk on demand; memory use does not grow with store
    or file size (apart from the manifests and a small pack cache)."""

    def __init__(self, path: str, codec: BlockCodec | None = None, cache_bytes: int = 256 << 20,
                 load_index: bool = False):
        self.f = open(path, "rb")
        try:
            self._open(codec, cache_bytes, load_index)
        except Exception:
            self.f.close()
            raise

    def _open(self, codec, cache_bytes, load_index):
        self.codec = codec or BlockCodec()
        self.f.seek(0, os.SEEK_END)
        self.file_size = size = self.f.tell()
        if size < 8 + FOOTER.size or self._read(0, 8) != STORE_MAGIC:
            raise IntegrityError("not a hybrid store")
        self.has_dict = False
        if size > 8 + HDR.size and HDR.unpack(self._read(8, HDR.size))[1] & FLAG_DICT:
            d, _, _ = self._block(8)
            self.codec.set_dictionary(d)
            self.has_dict = True
        moff, self.end = self._locate_footer(size)
        if self.end != size:
            print(f"warning: ignoring {size - self.end:,} trailing bytes from an interrupted "
                  f"write; using the last complete snapshot", file=sys.stderr)
        chain, off = [], moff
        while True:
            m, flags, bend = self._block(off)
            if not flags & FLAG_MANIFEST:
                raise IntegrityError(f"footer/chain does not point at a manifest ({off})")
            snap = self._parse_manifest(m, off, load_index)
            snap.block_end = bend
            chain.append(snap)
            if snap.version == 1 or snap.prev == 0:
                break
            if not 8 <= snap.prev < off:
                raise IntegrityError(f"bad snapshot chain link at {off}")
            off = snap.prev
        chain.reverse()
        if chain[0].version == 2 and chain[0].prev != 0:
            raise IntegrityError("snapshot chain does not start at the first snapshot")
        self.snapshots: list[Snapshot] = chain
        self.pack_offsets: list[int] = []
        for s in chain:
            if s.first_pack != len(self.pack_offsets):
                raise IntegrityError(f"pack ids out of order in snapshot at {s.offset}")
            self.pack_offsets.extend(s.packs)
        self.entries = chain[-1].entries        # newest snapshot (v1 API)
        self._cache: OrderedDict[int, list[bytes]] = OrderedDict()
        self._cache_max = cache_bytes           # decoded-pack cache budget
        self._cache_used = 0
        self.index: dict[bytes, int] = {}
        if load_index:
            self._build_index()

    # ---- low level ----
    def _read(self, off: int, n: int) -> bytes:
        self.f.seek(off)
        return self.f.read(n)

    def _block(self, off: int) -> tuple[bytes, int, int]:
        hdr = self._read(off, HDR.size)
        if len(hdr) != HDR.size:
            raise IntegrityError(f"truncated header at {off}")
        slen = HDR.unpack(hdr)[3]
        payload = self.f.read(slen)
        data, flags = self.codec.decode_block(hdr, payload, off)
        return data, flags, off + HDR.size + slen

    def _locate_footer(self, size: int) -> tuple[int, int]:
        moff, magic = FOOTER.unpack(self._read(size - FOOTER.size, FOOTER.size))
        if magic == STORE_MAGIC:
            if not 8 <= moff < size - FOOTER.size:
                raise IntegrityError("footer offset out of range")
            return moff, size
        # The tail is not a footer: an append was interrupted. Walk back to
        # the newest earlier footer whose manifest still decodes.
        win, ml = 1 << 20, len(STORE_MAGIC)
        hi = size
        while hi > 8:
            lo = max(8, hi - win)
            # read a little past hi so a magic straddling the window edge is seen
            buf = self._read(lo, min(hi + ml - 1, size) - lo)
            starts, p = [], buf.find(STORE_MAGIC)
            while p != -1:
                if lo + p < hi:
                    starts.append(lo + p)
                p = buf.find(STORE_MAGIC, p + 1)
            for s in reversed(starts):
                fstart, end = s - 8, s + ml
                if fstart < 8:
                    continue
                cand = struct.unpack("<Q", self._read(fstart, 8))[0]
                if 8 <= cand < fstart:
                    try:
                        _, flags, bend = self._block(cand)
                        if flags & FLAG_MANIFEST and bend == fstart:
                            return cand, end
                    except IntegrityError:
                        pass
            hi = lo
        raise IntegrityError("no valid footer found")

    @staticmethod
    def _parse_manifest(m: bytes, off: int, keep_index: bool) -> Snapshot:
        try:
            if m[:4] == MANIFEST_V2:
                prev, created, ll = struct.unpack_from("<QQH", m, 4)
                o = 4 + 18
                label = m[o:o + ll].decode("utf-8"); o += ll
                first_pack, npk = struct.unpack_from("<II", m, o); o += 8
                packs = np.frombuffer(m, dtype="<u8", count=npk, offset=o).tolist(); o += 8 * npk
                (ni,) = struct.unpack_from("<I", m, o); o += 4
                if o + 40 * ni > len(m):
                    raise ValueError("index section past end of manifest")
                digests, ptrs = b"", []
                if keep_index:
                    digests = m[o:o + 32 * ni]
                    ptrs = np.frombuffer(m, dtype="<u8", count=ni, offset=o + 32 * ni).tolist()
                o += 40 * ni
                version = 2
            else:
                (npk,) = struct.unpack_from("<I", m)
                packs = np.frombuffer(m, dtype="<u8", count=npk, offset=4).tolist()
                o = 4 + 8 * npk
                prev = created = first_pack = 0
                label, digests, ptrs, version = "", b"", [], 1
            (n,) = struct.unpack_from("<I", m, o); o += 4
            entries = []
            for _ in range(n):
                (pl,) = struct.unpack_from("<H", m, o); o += 2
                path = m[o:o + pl].decode("utf-8"); o += pl
                size, sha, cnt = struct.unpack_from("<Q32sI", m, o); o += 44
                ptr_list = np.frombuffer(m, dtype="<u8", count=cnt, offset=o).tolist(); o += 8 * cnt
                entries.append(FileEntry(path, size, sha, ptr_list))
            if o != len(m):
                raise ValueError("trailing bytes in manifest")
        except (struct.error, ValueError, UnicodeDecodeError) as e:
            raise IntegrityError(f"corrupt manifest at {off}: {e}") from e
        return Snapshot(off, version, prev, created, label, first_pack, packs, entries, digests, ptrs)

    def _build_index(self):
        for s in self.snapshots:
            if s.version == 2:
                d = s.index_digests
                for i, p in enumerate(s.index_ptrs):
                    self.index[d[32 * i:32 * i + 32]] = p
            else:
                # v1 stores carry no index: hash every chunk once.
                for k in range(len(s.packs)):
                    pid = s.first_pack + k
                    for i, c in enumerate(self._pack(pid)):
                        self.index.setdefault(hashlib.sha256(c).digest(), (pid << PTR_SHIFT) | i)

    # ---- data ----
    def _pack(self, pid: int) -> list[bytes]:
        pack = self._cache.get(pid)
        if pack is not None:
            self._cache.move_to_end(pid)
            return pack
        if pid >= len(self.pack_offsets):
            raise IntegrityError(f"pointer to missing pack {pid}")
        pack = _decode_pack(self._block(self.pack_offsets[pid])[0])
        self._cache[pid] = pack
        self._cache_used += sum(map(len, pack)) + 64 * len(pack)
        while self._cache_used > self._cache_max and len(self._cache) > 1:
            _, old = self._cache.popitem(last=False)
            self._cache_used -= sum(map(len, old)) + 64 * len(old)
        return pack

    def _chunk(self, ptr: int) -> bytes:
        pid, idx = ptr >> PTR_SHIFT, ptr & PTR_IDX_MASK
        pack = self._pack(pid)
        if idx >= len(pack):
            raise IntegrityError(f"pointer past end of pack {pid}")
        return pack[idx]

    def _snapshot(self, snapshot: int | None) -> Snapshot:
        if snapshot is None or snapshot == -1:
            return self.snapshots[-1]
        if not 1 <= snapshot <= len(self.snapshots):
            raise ValueError(f"snapshot {snapshot} does not exist (store has {len(self.snapshots)})")
        return self.snapshots[snapshot - 1]

    def iter_file(self, e: FileEntry):
        """Yield the file's chunks; raises IntegrityError at the end if the
        reassembled file does not match its recorded size and SHA-256."""
        h, n = hashlib.sha256(), 0
        for p in e.pointers:
            c = self._chunk(p)
            h.update(c)
            n += len(c)
            yield c
        if n != e.size or h.digest() != e.sha256:
            raise IntegrityError(f"SHA-256 mismatch restoring {e.path!r}")

    def read_file(self, e: FileEntry) -> bytes:
        return b"".join(self.iter_file(e))

    def unpack(self, out_dir: str, snapshot: int | None = None):
        root = os.path.realpath(out_dir)
        os.makedirs(root, exist_ok=True)
        for e in self._snapshot(snapshot).entries:
            dest = os.path.realpath(os.path.join(root, *_safe_parts(e.path)))
            if dest == root or os.path.commonpath([root, dest]) != root:
                raise IntegrityError(f"unsafe path in manifest: {e.path!r}")
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            tmp = dest + ".hcs-partial"
            try:
                with open(tmp, "wb") as fh:
                    for c in self.iter_file(e):
                        fh.write(c)
                os.replace(tmp, dest)
            except BaseException:
                try:
                    os.remove(tmp)
                except OSError:
                    pass
                raise

    def verify(self, snapshot: int | None = None) -> int:
        """Check every file of one snapshot, or of all snapshots when
        snapshot is None. Files identical to one already checked are skipped.
        Returns the number of file entries covered."""
        snaps = self.snapshots if snapshot is None else [self._snapshot(snapshot)]
        done, n = set(), 0
        for s in snaps:
            for e in s.entries:
                key = (e.sha256, e.size, tuple(e.pointers))
                if key not in done:
                    for _ in self.iter_file(e):
                        pass
                    done.add(key)
                n += 1
        return n

    def unused_ranges(self) -> list[tuple[int, int]]:
        """Byte ranges no snapshot depends on (superseded footers)."""
        return [(s.block_end, s.block_end + FOOTER.size) for s in self.snapshots[:-1]]

    def close(self):
        self.f.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def _printable(s: str) -> str:
    """Store text (labels, paths) comes from the store file. Escape control
    and other non-printable characters so it cannot move the cursor, change
    colours or hide text when printed to a terminal."""
    return s if s.isprintable() else "".join(c if c.isprintable() else repr(c)[1:-1] for c in s)


def _fmt(st: Stats) -> str:
    r = st.input_bytes / st.store_bytes if st.store_bytes else 0
    return (f"snapshot={st.snapshot} files={st.files} input={st.input_bytes:,}B "
            f"added={st.added_bytes:,}B store={st.store_bytes:,}B ratio={r:.2f}x\n"
            f"chunks total={st.chunks_total} unique={st.chunks_unique} dedup_saved={st.dedup_bytes:,}B "
            f"packs={st.packs}\n"
            f"media_files={st.media_files} near_dup_images={st.near_dup_images} "
            f"raw_fallback_blocks={st.raw_fallback_blocks} ({st.raw_fallback_bytes:,}B)\n"
            f"codecs={st.codec_counts} dict_coded={st.dict_blocks} dict={st.dict_bytes:,}B "
            f"manifest={st.manifest_bytes:,}B")


def _write(store: str, src: str, append: bool, level: int = 19, workers: int | None = None,
           filters: bool = False, jpeg: bool = False) -> int:
    if not os.path.isdir(src):
        print(f"error: {src} is not a directory", file=sys.stderr)
        return 2
    t0 = time.time()
    w = StoreWriter(store, codec=BlockCodec(zstd_level=level, filters=filters, jpeg=jpeg),
                    append=append, workers=workers)
    if w.recovered_bytes:
        print(f"note: discarded {w.recovered_bytes:,} bytes left by an interrupted earlier run",
              file=sys.stderr)
    try:
        w.add_tree(src)
        st = w.close()
    except BaseException:
        w.abort()
        raise
    dt = time.time() - t0
    print(_fmt(st))
    print(f"time={dt:.1f}s ({st.input_bytes / 1e6 / dt if dt else 0:.1f} MB/s)")
    return 0


def main(argv) -> int:
    ap = argparse.ArgumentParser(prog="hybridstore", description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, hlp in (("pack", "pack a directory into a NEW store (overwrites)"),
                      ("backup", "add a snapshot of a directory (creates the store if missing)")):
        p = sub.add_parser(name, help=hlp)
        p.add_argument("input_dir"); p.add_argument("store")
        p.add_argument("--level", type=int, default=19,
                       help="zstd level 1-22 (default 19; 9 is ~15x faster for ~10%% less ratio)")
        p.add_argument("--workers", type=int, default=None,
                       help="threads (default: CPU count, max 16; 1 = single-threaded)")
        p.add_argument("--filters", action="store_true",
                       help="also try delta (audio/bitmaps) and x86 (programs) filters; smaller "
                            "stores for that data, which older hybridstore versions cannot read")
        p.add_argument("--jpeg", action="store_true",
                       help="recompress JPEG photos losslessly (typically 15-20%% smaller, restored "
                            "byte for byte); needs `pip install imagecodecs` to write and to read")
    p = sub.add_parser("list", help="list snapshots")
    p.add_argument("store")
    p = sub.add_parser("unpack", help="restore a snapshot (default: newest)")
    p.add_argument("store"); p.add_argument("output_dir")
    p.add_argument("--snapshot", type=int, default=None, help="1-based snapshot number")
    p = sub.add_parser("verify", help="check every file of every snapshot")
    p.add_argument("store")
    a = ap.parse_args(argv)

    try:
        if a.cmd == "pack":
            return _write(a.store, a.input_dir, append=False, level=a.level, workers=a.workers,
                          filters=a.filters, jpeg=a.jpeg)
        if a.cmd == "backup":
            return _write(a.store, a.input_dir, append=True, level=a.level, workers=a.workers,
                          filters=a.filters, jpeg=a.jpeg)
        with StoreReader(a.store) as r:
            if a.cmd == "list":
                print(f"{'#':>3}  {'created':19}  {'files':>7}  {'bytes':>15}  source")
                for i, s in enumerate(r.snapshots, 1):
                    when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(s.created)) if s.created else "(v1 store)"
                    print(f"{i:>3}  {when:19}  {len(s.entries):>7}  {s.input_bytes:>15,}  {_printable(s.label)}")
                print(f"store size {r.end:,} bytes")
            elif a.cmd == "unpack":
                r.unpack(a.output_dir, a.snapshot)
                print("ok")
            else:
                n = r.verify()
                print(f"verified {n} files across {len(r.snapshots)} snapshot(s), all bit-exact")
        return 0
    except (IntegrityError, ValueError, OSError) as e:
        print(f"error: {_printable(str(e))}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
