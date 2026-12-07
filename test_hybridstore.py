#!/usr/bin/env python3
"""Self-contained checks for hybridstore (run: python test_hybridstore.py).
Needs git on PATH for the v1-compatibility test (it loads the v1 engine from
commit 60ba952)."""
import hashlib, importlib.util, io, os, random, shutil, subprocess, sys, tempfile, zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import hybridstore as hs

os.makedirs(os.path.join(HERE, "bench_data"), exist_ok=True)   # gitignored; keeps temp data off C:
TMP = tempfile.mkdtemp(prefix="hcs-test-", dir=os.path.join(HERE, "bench_data"))
rng = random.Random(1)
passed = []


def check(name):
    def deco(fn):
        fn()
        passed.append(name)
        print(f"ok  {name}")
        return fn
    return deco


def tree(root, files):
    for rel, data in files.items():
        p = os.path.join(root, *rel.split("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "wb").write(data)


def same_tree(a, b):
    fa = {os.path.relpath(os.path.join(d, f), a): os.path.join(d, f) for d, _, fs in os.walk(a) for f in fs}
    fb = {os.path.relpath(os.path.join(d, f), b): os.path.join(d, f) for d, _, fs in os.walk(b) for f in fs}
    assert fa.keys() == fb.keys(), (sorted(fa.keys() ^ fb.keys())[:5])
    for k in fa:
        assert open(fa[k], "rb").read() == open(fb[k], "rb").read(), k


def text(n, seed):
    r = random.Random(seed)
    words = [bytes(r.choice(b"abcdefghijklmnop") for _ in range(r.randint(2, 9))) for _ in range(400)]
    out = bytearray()
    while len(out) < n:
        out += b" ".join(r.choice(words) for _ in range(12)) + b"\n"
    return bytes(out[:n])


@check("streaming chunker gives the same cuts as whole-buffer chunking")
def _():
    c = hs.FastCDC()
    for n in (0, 1, 2048, 2049, 70_000, 3_000_000):
        data = os.urandom(n) if n % 2 else text(n, n)
        whole = list(c.chunks(data))
        for seg in (65_536, 100_000, 1 << 20, hs.SEGMENT):
            assert list(c.stream_chunks(io.BytesIO(data), seg)) == whole, (n, seg)


@check("doubling gear hash equals the 64-term definition; threaded hashing gives the same cuts")
def _():
    from concurrent.futures import ThreadPoolExecutor
    import numpy as np
    c = hs.FastCDC()
    data = os.urandom(300_000)
    g = hs.GEAR[np.frombuffer(data, dtype=np.uint8)]
    ref = np.zeros(len(data), dtype=np.uint64)
    with np.errstate(over="ignore"):
        for k in range(64):
            ref[k:] += g[:len(data) - k] << np.uint64(k)
    assert np.array_equal(c._gear_hash(data), ref)
    big = os.urandom(5_000_000) + text(4_500_000, 7)
    with ThreadPoolExecutor(8) as pool:
        assert c._cuts(big, True, pool) == c._cuts(big, True)
        assert list(c.stream_chunks(io.BytesIO(big), pool=pool)) == list(c.chunks(big))


@check("multi-threaded writer produces a byte-identical store to single-threaded")
def _():
    src = os.path.join(TMP, "mt")
    files = {f"t/{i}.txt": text(rng.randint(1_000, 400_000), 500 + i) for i in range(60)}
    files["big.log"] = text(20_000_000, 9)            # > PREP_MAX: streamed, pool-hashed
    files["dup.log"] = files["big.log"]
    files["rand.bin"] = os.urandom(3_000_000)
    files["pic.png"] = b"\x89PNG\r\n\x1a\n" + os.urandom(500_000)
    tree(src, files)
    real_time, outs = hs.time.time, []
    hs.time.time = lambda: 1_700_000_000.0
    try:
        for workers in (1, 8):
            store = os.path.join(TMP, f"mt{workers}.hcs")
            w = hs.StoreWriter(store, workers=workers); w.add_tree(src, use_dictionary=False); w.close()
            outs.append(open(store, "rb").read())
    finally:
        hs.time.time = real_time
    assert outs[0] == outs[1]
    with hs.StoreReader(os.path.join(TMP, "mt8.hcs")) as r:
        out = os.path.join(TMP, "mtout"); r.unpack(out); same_tree(src, out)


@check("WAV / BMP are chunked and fully compressed, not treated as media")
def _():
    pcm = bytes((i * 7 // 3) & 0xFF for i in range(2_000_000))
    wav = b"RIFF" + (len(pcm) + 36).to_bytes(4, "little") + b"WAVEfmt " + bytes(24) + pcm
    assert hs.detect_modality(wav[:16]) == "wave" and hs.media_kind(wav[:16]) is None
    assert hs.media_kind(b"BM" + bytes(14)) is None and hs.media_kind(b"\x89PNG\r\n\x1a\n" + bytes(8)) == "png"
    src = os.path.join(TMP, "wav"); tree(src, {"a.wav": wav})
    store = os.path.join(TMP, "wav.hcs")
    w = hs.StoreWriter(store); w.add_tree(src); st = w.close()
    assert st.media_files == 0 and st.store_bytes < len(wav) // 20, st.store_bytes


@check("incremental backup: snapshots restore bit-exact and dedup across runs")
def _():
    src = os.path.join(TMP, "inc")
    base = {f"dir/f{i}.txt": text(200_000, i) for i in range(20)}
    tree(src + "1", base)
    edited = dict(base)
    edited["dir/f3.txt"] = base["dir/f3.txt"][:5000] + b"INSERTED\n" + base["dir/f3.txt"][5000:]
    edited["new.bin"] = os.urandom(50_000)
    del edited["dir/f7.txt"]
    tree(src + "2", edited)
    store = os.path.join(TMP, "inc.hcs")
    w = hs.StoreWriter(store, append=True); w.add_tree(src + "1"); s1 = w.close()
    w = hs.StoreWriter(store, append=True); w.add_tree(src + "2"); s2 = w.close()
    assert s1.snapshot == 1 and s2.snapshot == 2
    assert s2.dedup_bytes > 0.9 * s2.input_bytes, s2
    assert s2.added_bytes < 0.2 * s1.added_bytes, (s1.added_bytes, s2.added_bytes)
    with hs.StoreReader(store) as r:
        assert len(r.snapshots) == 2 and r.verify() == 20 + 20
        for i in (1, 2):
            out = os.path.join(TMP, f"inc_out{i}")
            r.unpack(out, snapshot=i)
            same_tree(src + str(i), out)
        assert all("\\" not in e.path for s in r.snapshots for e in s.entries)


@check("v1 stores still read, and can be appended to")
def _():
    code = subprocess.run(["git", "-C", HERE, "show", "60ba952:hybridstore.py"],
                          capture_output=True, check=True).stdout
    p = os.path.join(TMP, "hybridstore_v1.py")
    open(p, "wb").write(code)
    spec = importlib.util.spec_from_file_location("hybridstore_v1", p)
    v1 = importlib.util.module_from_spec(spec)
    sys.modules["hybridstore_v1"] = v1
    spec.loader.exec_module(v1)
    src = os.path.join(TMP, "v1src")
    tree(src, {f"a{i}.txt": text(100_000, 50 + i) for i in range(5)})
    store = os.path.join(TMP, "v1.hcs")
    w = v1.StoreWriter(store); w.add_tree(src); w.close()
    with hs.StoreReader(store) as r:
        assert r.snapshots[0].version == 1 and r.verify() == 5
    w = hs.StoreWriter(store, append=True); w.add_tree(src); st = w.close()
    assert st.chunks_unique == 0 and st.snapshot == 2, st      # all chunks deduped against v1 data
    with hs.StoreReader(store) as r:
        assert len(r.snapshots) == 2 and r.verify() == 10
        out = os.path.join(TMP, "v1out"); r.unpack(out); same_tree(src, out)


@check("interrupted append: readers fall back to the last complete snapshot, next backup cleans up")
def _():
    src = os.path.join(TMP, "crash")
    tree(src, {f"x{i}.txt": text(300_000, 90 + i) for i in range(4)})
    store = os.path.join(TMP, "crash.hcs")
    w = hs.StoreWriter(store, append=True); w.add_tree(src); w.close()
    good = os.path.getsize(store)
    tree(src, {"x9.txt": os.urandom(3_000_000)})
    w = hs.StoreWriter(store, append=True); w.add_tree(src); w._flush(); w._drain(); w._shutdown()
    w.f.close()                                # "crash": packs written, no manifest/footer
    assert os.path.getsize(store) > good
    with hs.StoreReader(store) as r:
        assert r.end == good and len(r.snapshots) == 1 and r.verify() == 4
    w = hs.StoreWriter(store, append=True)
    assert w.recovered_bytes > 0
    w.add_tree(src); w.close()
    with hs.StoreReader(store) as r:
        assert len(r.snapshots) == 2 and r.end == os.path.getsize(store) and r.verify() == 9


@check("failed run is rolled back (abort)")
def _():
    store = os.path.join(TMP, "crash.hcs")
    before = open(store, "rb").read()
    w = hs.StoreWriter(store, append=True)
    w.add_file("junk.bin", os.urandom(2_000_000)); w._flush(); w._drain()
    w.abort()
    assert open(store, "rb").read() == before


@check("unsafe manifest paths are rejected")
def _():
    for bad in ("../x", "a/../../x", "/abs", "a//b", "..\\x", "a/./b"):
        try:
            hs._safe_parts(bad)
        except hs.IntegrityError:
            continue
        raise AssertionError(bad)
    assert hs._safe_parts("a/b\\c.txt") == ["a", "b", "c.txt"]


@check("large media (> 64 MiB) is streamed in chunks and restores bit-exact")
def _():
    src = os.path.join(TMP, "media")
    os.makedirs(src)
    p = os.path.join(src, "big.mp4")
    with open(p, "wb") as f:
        f.write(b"\x00\x00\x00\x18ftypmp42")
        for _ in range(70):
            f.write(os.urandom(1 << 20))
    store = os.path.join(TMP, "media.hcs")
    w = hs.StoreWriter(store); w.add_tree(src); st = w.close()
    assert st.media_files == 1 and st.chunks_total > 1000 and st.codec_counts["raw"] == st.packs, st
    with hs.StoreReader(store) as r:
        out = os.path.join(TMP, "media_out"); r.unpack(out); same_tree(src, out)


@check("bit flips in a multi-snapshot store are detected or hit only unused bytes")
def _():
    store = os.path.join(TMP, "inc.hcs")
    data = bytearray(open(store, "rb").read())
    with hs.StoreReader(store) as r:
        unused = r.unused_ranges()
    r7 = random.Random(7)
    caught = harmless = 0
    for _ in range(150):
        bad = bytearray(data)
        i = r7.randrange(8, len(bad) - hs.FOOTER.size)
        bad[i] ^= 1 << r7.randrange(8)
        p = store + ".bad"
        open(p, "wb").write(bad)
        try:
            with hs.StoreReader(p) as rr:
                rr.verify()
            assert any(a <= i < b for a, b in unused), f"undetected flip at {i}"
            harmless += 1
        except hs.IntegrityError:
            caught += 1
        os.remove(p)
    assert caught + harmless == 150


def x86_like(n, seed):
    """Bytes shaped like x86 code: short filler runs and E8/E9 calls to a few
    shared targets, written as rel32 displacements like a real program."""
    r = random.Random(seed)
    targets = [r.randrange(0, n) for _ in range(40)]
    ops = [bytes(r.randrange(256) for _ in range(r.randint(1, 4))) for _ in range(64)]
    out = bytearray()
    while len(out) < n - 5:
        for _ in range(r.randint(1, 3)):
            out += r.choice(ops)
        out.append(r.choice((0xE8, 0xE9)))
        out += ((r.choice(targets) - (len(out) + 4)) & 0xFFFFFFFF).to_bytes(4, "little")
    return bytes(out[:n])


def pcm_like(n_samples, seed):
    import numpy as np
    t = np.arange(n_samples)
    noise = np.random.default_rng(seed).normal(0, 40, (n_samples, 2))
    wave = 6000 * np.sin(2 * np.pi * 220 * t / 44100)[:, None] + noise
    return wave.astype("<i2").tobytes()


@check("delta and x86 filters invert exactly, including short and edge inputs")
def _():
    r5 = random.Random(5)
    for n in (0, 1, 2, 3, 4, 5, 7, 8, 9, 4096, 65537):
        data = bytes(r5.randrange(256) for _ in range(n))
        for stride in range(1, 9):
            enc = hs._delta_encode(data, stride)
            assert len(enc) == n and hs._delta_decode(enc, stride) == data, (n, stride)
        calls = bytes(r5.choice((0xE8, 0xE9, r5.randrange(256))) for _ in range(n))
        for d in (data, calls, b"\xe8" * n):
            assert hs._bcj_convert(hs._bcj_convert(d, True), False) == d, n


@check("--filters: PCM, bitmap and x86 data use delta/bcj, shrink, and restore bit-exact")
def _():
    pcm = pcm_like(600_000, 3)
    wav = b"RIFF" + (len(pcm) + 36).to_bytes(4, "little") + b"WAVEfmt " + bytes(24) + pcm
    r9 = random.Random(9)
    bmp = b"BM" + bytes(52) + bytes(((x * 255 // 800) + r9.randrange(3)) & 0xFF if c == 0 else
                                    ((y * 255 // 600) + r9.randrange(3)) & 0xFF
                                    for y in range(600) for x in range(800) for c in (0, 1, 2))
    files = {"a.wav": wav, "b.bmp": bmp, "prog.bin": x86_like(1_500_000, 4), "notes.txt": text(300_000, 5)}
    src = os.path.join(TMP, "filt"); tree(src, files)
    sizes, stats = {}, {}
    for on in (False, True):
        store = os.path.join(TMP, f"filt{int(on)}.hcs")
        w = hs.StoreWriter(store, codec=hs.BlockCodec(filters=on)); w.add_tree(src); stats[on] = w.close()
        sizes[on] = os.path.getsize(store)
        out = os.path.join(TMP, f"filt{int(on)}_out")
        with hs.StoreReader(store) as r:
            assert r.verify() == len(files)
            r.unpack(out)
        same_tree(src, out)
    assert stats[False].codec_counts["delta"] == stats[False].codec_counts["bcj"] == 0
    assert stats[True].codec_counts["delta"] > 0 and stats[True].codec_counts["bcj"] > 0, stats[True].codec_counts
    assert sizes[True] < sizes[False] * 0.9, sizes


@check("damaged filter blocks are rejected, not restored wrong")
def _():
    c = hs.BlockCodec(filters=True)
    data = pcm_like(200_000, 6)
    block, info = c.encode(data)
    assert info["codec"] == hs.CODEC_DELTA, info
    hdr, payload = block[:hs.HDR.size], block[hs.HDR.size:]
    assert c.decode_block(hdr, payload, 0)[0] == data
    magic, flags, olen, _, crc = hs.HDR.unpack(hdr)
    other = next(k for k in range(1, 9) if k != payload[0])
    flipped = bytearray(payload); flipped[len(flipped) // 2] ^= 0x10
    for bad in (bytes([0]) + payload[1:], bytes([9]) + payload[1:], bytes([other]) + payload[1:],
                bytes(flipped), b""):
        try:
            c.decode_block(hs.HDR.pack(magic, flags, olen, len(bad), crc), bad, 0)
        except hs.IntegrityError:
            continue
        raise AssertionError("damaged delta block was accepted")


@check("decompression bombs are refused before they expand (zstd, zlib, delta, bcj)")
def _():
    import tracemalloc, zlib, zstandard
    c = hs.BlockCodec()
    big = 256 << 20                      # 256 MiB of zeros packs into a few KiB
    zf = zstandard.ZstdCompressor(level=1).compress(bytes(big))
    zl = zlib.compress(bytes(64 << 20), 9)
    cases = [(hs.CODEC_ZSTD, zf), (hs.CODEC_DELTA, bytes([1]) + zf), (hs.CODEC_BCJ, zf), (hs.CODEC_ZLIB, zl)]
    tracemalloc.start()
    for codec, payload in cases:
        hdr = hs.HDR.pack(hs.BLOCK_MAGIC, codec, 100, len(payload), 0)   # header claims 100 bytes
        try:
            c.decode_block(hdr, payload, 0)
        except hs.IntegrityError:
            pass
        else:
            raise AssertionError(f"codec {codec} accepted a bomb")
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert peak < 16 << 20, peak


@check("fast x86 filter matches the original byte-by-byte loop")
def _():
    def bcj_ref(data, encode):
        b = bytearray(data); i, n = 0, len(b) - 5
        while i <= n:
            if b[i] not in (0xE8, 0xE9):
                i += 1; continue
            rel = int.from_bytes(b[i + 1:i + 5], "little")
            val = (rel + i + 5) & 0xFFFFFFFF if encode else (rel - (i + 5)) & 0xFFFFFFFF
            b[i + 1:i + 5] = val.to_bytes(4, "little"); i += 5
        return bytes(b)
    r = random.Random(11)
    for n in list(range(0, 24)) + [4095, 70_001]:
        for d in (bytes(r.randrange(256) for _ in range(n)), b"\xe9" * n,
                  bytes(r.choice((0xE8, 0xE9, 0, 0xFF)) for _ in range(n))):
            for enc in (True, False):
                assert hs._bcj_convert(d, enc) == bcj_ref(d, enc), (n, enc)
            for st in range(1, 9):
                enc = hs._delta_encode(d, st)
                assert hs._delta_decode(enc, st) == d, (n, st)


def photo_jpeg(w, h, seed, **save):
    """A photo-like JPEG (gradient + texture + grain) made with Pillow."""
    from PIL import Image
    import numpy as np
    r = np.random.default_rng(seed)
    y, x = np.mgrid[0:h, 0:w]
    base = np.stack([(x * 255 / w), (y * 255 / h), ((x + y) * 128 / (w + h))], -1)
    tex = 40 * np.sin(x / (7 + seed)) [..., None] * np.cos(y / 11)[..., None]
    img = np.clip(base + tex + r.normal(0, 12, (h, w, 3)), 0, 255).astype(np.uint8)
    b = io.BytesIO()
    Image.fromarray(img).save(b, "JPEG", **save)
    return b.getvalue()


HAVE_JXL = hs.jpeg_recompress_available()
try:
    import PIL  # noqa: F401  (test images are made with Pillow)
except ImportError:
    HAVE_JXL = False
if not HAVE_JXL:
    print("skip --jpeg checks (needs imagecodecs and Pillow)")


def jpeg_check(name):
    return check(name) if HAVE_JXL else (lambda fn: fn)


@jpeg_check("--jpeg: JPEGs shrink, restore byte for byte, and other files are untouched")
def _():
    exif = b"\xff\xe1" + (2 + 3000).to_bytes(2, "big") + b"Exif\0\0" + bytes(range(256)) * 11 + b"x" * 178
    j1 = photo_jpeg(640, 480, 1, quality=92)
    files = {
        "a.jpg": j1,
        "b/progressive.jpg": photo_jpeg(500, 375, 2, quality=85, progressive=True, optimize=True),
        "b/subsampled.jpeg": photo_jpeg(333, 251, 3, quality=75, subsampling=2),
        "c/exif.jpg": j1[:2] + exif + j1[2:],
        "c/trailer.jpg": photo_jpeg(300, 200, 4, quality=90) + b"MOTION-PHOTO-TRAILER" * 500,
        "d/truncated.jpg": j1[:len(j1) // 2],
        "d/not-really.jpg": b"\xff\xd8\xff" + os.urandom(5000),
        "e/notes.txt": text(80_000, 31),
    }
    from PIL import Image
    g = io.BytesIO(); Image.open(io.BytesIO(j1)).convert("L").save(g, "JPEG", quality=88)
    files["c/gray.jpg"] = g.getvalue()
    src = os.path.join(TMP, "jpg-src"); tree(src, files)
    stores, sizes = {}, {}
    real_time = hs.time.time
    for jpeg, workers in ((False, 1), (True, 1), (True, 4)):
        store = os.path.join(TMP, f"jpg-{jpeg}-{workers}.hcs")
        w = hs.StoreWriter(store, codec=hs.BlockCodec(jpeg=jpeg), workers=workers)
        w.add_tree(src)
        hs.time.time = lambda: 1_700_000_000        # same manifest timestamp for the comparison
        try:
            st = w.close()
        finally:
            hs.time.time = real_time
        stores[jpeg, workers], sizes[jpeg, workers] = store, st.store_bytes
        if jpeg:
            assert st.codec_counts["jpeg"] == 6, st.codec_counts
        out = os.path.join(TMP, f"jpg-out-{jpeg}-{workers}")
        with hs.StoreReader(store) as r:
            r.unpack(out)
            assert r.verify() == len(files)
        same_tree(src, out)
    assert open(stores[True, 1], "rb").read() == open(stores[True, 4], "rb").read()
    jpeg_bytes = sum(len(v) for k, v in files.items() if k.endswith((".jpg", ".jpeg")))
    saved = sizes[False, 1] - sizes[True, 1]
    assert saved > jpeg_bytes * 0.08, (saved, jpeg_bytes)


@jpeg_check("--jpeg blocks: damage, bad lengths and pixel bombs are refused before decoding")
def _():
    import tracemalloc
    from PIL import Image
    c = hs.BlockCodec(jpeg=True)
    jpg = photo_jpeg(400, 300, 7, quality=90)
    payload = hs._encode_pack([jpg])
    block, info = c.encode(payload, hs.FLAG_MEDIA)
    assert info["codec"] == hs.CODEC_JPEG, info
    hdr, body = block[:hs.HDR.size], block[hs.HDR.size:]
    assert c.decode_block(hdr, body, 0)[0] == payload
    assert hs.BlockCodec().decode_block(hdr, body, 0)[0] == payload     # any reader with imagecodecs
    magic, flags, olen, _, crc = hs.HDR.unpack(hdr)
    def refused(fl, ol, bad):
        try:
            c.decode_block(hs.HDR.pack(magic, fl, ol, len(bad), crc), bad, 0)
        except hs.IntegrityError:
            return True
        return False
    for i in (len(body) // 3, len(body) // 2, len(body) - 3):
        flipped = bytearray(body); flipped[i] ^= 0x22
        assert refused(flags, olen, bytes(flipped)), i
    assert refused(flags, olen, body[:len(body) // 2])
    assert refused(flags, olen, b"")
    assert refused(flags & ~hs.FLAG_MEDIA, olen, body)          # only media blocks may be jpeg
    assert refused(flags, 8, body) and refused(flags, hs.JPEG_MAX_BYTES + 9, body)
    assert refused(flags, olen - 1, body)                       # output buffer too small
    # A flat 4000x4000 grey JPEG transcodes to < 2 KB. A header claiming it
    # rebuilds a 1000-byte JPEG must be refused from the JPEG XL header alone.
    flat = io.BytesIO(); Image.new("RGB", (4000, 4000), (128, 128, 128)).save(flat, "JPEG", quality=50)
    bomb = hs._jxl_codec().jpegxl_encode_jpeg(flat.getvalue())
    assert len(bomb) < 4096
    tracemalloc.start()
    assert refused(hs.FLAG_MEDIA | hs.CODEC_JPEG, 8 + 1000, bomb)
    assert tracemalloc.get_traced_memory()[1] < 4 << 20
    tracemalloc.stop()
    # Without imagecodecs: a clear error, never a wrong file.
    saved = hs._jxl
    try:
        hs._jxl = False
        try:
            hs.BlockCodec().decode_block(hdr, body, 0)
        except hs.IntegrityError as e:
            assert "imagecodecs" in str(e)
        else:
            raise AssertionError("decoded without imagecodecs")
        try:
            hs.BlockCodec(jpeg=True)
        except hs.IntegrityError:
            pass
        else:
            raise AssertionError("--jpeg accepted without imagecodecs")
    finally:
        hs._jxl = saved


@jpeg_check("--jpeg skips JPEGs it cannot transcode or that are over the pixel limits")
def _():
    j = photo_jpeg(120, 80, 9, quality=90)
    assert hs._jpeg_dims(j) == (120, 80)
    assert hs._jpeg_dims(photo_jpeg(77, 55, 9, progressive=True)) == (77, 55)
    for bad in (b"", b"\xff\xd8", j[:20], b"\xff\xd8\xff\xc9\x00\x11" + j[6:], b"\xff\xd8\xff\xda\x00\x02"):
        assert hs._jpeg_dims(bad) is None, bad[:8]
    assert hs._jpeg_encode(j[:len(j) // 2]) is None
    saved = hs.JPEG_MAX_PIXELS
    try:
        hs.JPEG_MAX_PIXELS = 120 * 80 - 1
        assert hs._jpeg_encode(j) is None
        c = hs.BlockCodec(jpeg=True)
        block, info = c.encode(hs._encode_pack([j]), hs.FLAG_MEDIA)
        assert info["codec"] != hs.CODEC_JPEG
    finally:
        hs.JPEG_MAX_PIXELS = saved
    assert hs._jpeg_encode(j) is not None
    # Two-chunk packs and non-media blocks are never transcoded.
    c = hs.BlockCodec(jpeg=True)
    assert c.encode(hs._encode_pack([j, j]), hs.FLAG_MEDIA)[1]["codec"] != hs.CODEC_JPEG
    assert c.encode(hs._encode_pack([j]), 0)[1]["codec"] != hs.CODEC_JPEG


@check("restore refuses Windows device names, trailing dots and escaping paths")
def _():
    for bad in ("../x", "a/../../x", "/abs", "a//b", "a/./b", "nul\0x"):
        try:
            hs._safe_parts(bad)
        except hs.IntegrityError:
            continue
        raise AssertionError(bad)
    saved = hs.os.name
    try:
        hs.os.name = "nt"
        for bad in ("CON", "dir/nul.txt", "Com1.log", "lpt9", "a/b.", "a/b ", "c:x", "x:stream", "aux .txt"):
            try:
                hs._safe_parts(bad)
            except hs.IntegrityError:
                continue
            raise AssertionError(bad)
        for ok in ("console.txt", "connect", "a/b.c", "COM10", ".hidden"):
            hs._safe_parts(ok)
    finally:
        hs.os.name = saved


def deflate_docs(seed):
    """Files whose contents are deflate streams: zip (two levels, a stored
    entry), Office-like zip, gzip (two members), tar.gz, PNG (several IDAT
    chunks, filtered strategy), PDF (zlib streams plus one zlib cannot
    reproduce), and a zip whose stream no zlib setting matches."""
    import gzip, tarfile, zipfile
    r = random.Random(seed)
    txt = [text(r.randint(20_000, 90_000), seed * 10 + i) for i in range(6)]
    def zipped(entries, level):
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED, compresslevel=level) as z:
            for name, data, method in entries:
                z.writestr(zipfile.ZipInfo(name, (2024, 1, 2, 3, 4, 6)), data, compress_type=method)
        return b.getvalue()
    D, S = zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED
    docx = zipped([("[Content_Types].xml", b"<Types>" + txt[0][:3000] + b"</Types>", D),
                   ("word/document.xml", b"<w:document>" + txt[1] + b"</w:document>", D),
                   ("word/media/image1.bin", os.urandom(5000), S)], 6)
    tgz = io.BytesIO()
    with tarfile.open(fileobj=tgz, mode="w:gz") as t:
        for i in (2, 3):
            info = tarfile.TarInfo(f"pkg/f{i}.txt"); info.size = len(txt[i]); info.mtime = 1_700_000_000
            t.addfile(info, io.BytesIO(txt[i]))
    gz2 = gzip.compress(txt[4], 9, mtime=0) + gzip.compress(txt[5][:20_000], 1, mtime=0)
    # PNG: 16-bit-ish gradient rows with filter bytes, zlib Z_FILTERED, split IDATs
    rows = b"".join(b"\x01" + bytes((x * 3 + y + r.randrange(4)) & 0xFF for x in range(600)) for y in range(200))
    c = zlib.compressobj(6, zlib.DEFLATED, 15, 9, zlib.Z_FILTERED)
    idat = c.compress(rows) + c.flush()
    def chunk(t, d):
        return len(d).to_bytes(4, "big") + t + d + (zlib.crc32(t + d) & 0xFFFFFFFF).to_bytes(4, "big")
    png = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", (600).to_bytes(4, "big") + (200).to_bytes(4, "big") + b"\x08\x00\x00\x00\x00")
           + b"".join(chunk(b"IDAT", idat[i:i + 8192]) for i in range(0, len(idat), 8192)) + chunk(b"IEND", b""))
    rle = zlib.compressobj(6, zlib.DEFLATED, 15, 8, zlib.Z_RLE)
    odd = rle.compress(txt[0][:30_000]) + rle.flush()            # Z_RLE: never tried, stays as is
    pdf = (b"%PDF-1.4\n1 0 obj\n<< /Length " + str(len(zlib.compress(txt[1], 9))).encode()
           + b" /Filter /FlateDecode >>\nstream\n" + zlib.compress(txt[1], 9) + b"\nendstream\nendobj\n2 0 obj\n<< >>\nstream\r\n" + zlib.compress(txt[2], 1)
           + b"\nendstream\nendobj\n3 0 obj\n<< >>\nstream\n" + odd + b"\nendstream\nendobj\n%%EOF\n")
    return {
        "a.zip": zipped([("x/1.txt", txt[0], D), ("x/2.txt", txt[1], D), ("x/raw.bin", os.urandom(3000), S)], 6),
        "b.zip": zipped([("y.txt", txt[2], D)], 9),
        "doc/report.docx": docx,
        "pkg.tar.gz": tgz.getvalue(),
        "two-members.gz": gz2,
        "img/gradient.png": png,
        "doc/paper.pdf": pdf,
        "odd.gz": b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03" + odd[2:-4] + b"\x00" * 8,
        "notes.txt": text(40_000, seed),
    }


@check("classic deflate port writes the same bytes as zlib; self-test digest matches")
def _():
    d = hs._selftest_input()
    assert hashlib.sha256(b"".join(hs._deflate_classic(d, *p) for p in hs._SELFTEST_PARAMS)).hexdigest() \
        == hs._SELFTEST_SHA256
    assert hs.zlib_is_classic(), "this Python's zlib is not classic zlib; the port cannot be cross-checked here"
    r = random.Random(5)
    for i in range(40):
        kind = i % 4
        if kind == 0:
            data = os.urandom(r.randrange(0, 5000))
        elif kind == 1:
            data = bytes(r.choice(b"ab") for _ in range(r.randrange(0, 40_000)))
        elif kind == 2:
            data = text(r.randrange(0, 120_000), i)
        else:
            data = bytes(r.randrange(256) for _ in range(r.randrange(1, 60))) * r.randrange(1, 900)
        p = (r.randrange(1, 10), r.choice((8, 9, r.randrange(1, 10))), r.choice((15, r.randrange(9, 16))),
             r.choice((0, 1)), r.random() < 0.5)
        assert hs._deflate_classic(data, *p) == hs._zlib_deflate(data, *p), (i, len(data), p)


@check("--recompress: deflate files shrink and restore byte for byte, also with the pure-Python encoder")
def _():
    files = deflate_docs(1)
    src = os.path.join(TMP, "rc-src"); tree(src, files)
    stores, sizes = {}, {}
    real_time = hs.time.time
    for rc, workers in ((False, 1), (True, 1), (True, 4)):
        store = os.path.join(TMP, f"rc-{rc}-{workers}.hcs")
        w = hs.StoreWriter(store, codec=hs.BlockCodec(recompress=rc), workers=workers)
        w.add_tree(src)
        hs.time.time = lambda: 1_700_000_000
        try:
            st = w.close()
        finally:
            hs.time.time = real_time
        stores[rc, workers], sizes[rc, workers] = store, st.store_bytes
        assert st.codec_counts["rebuild"] == (7 if rc else 0), st.codec_counts
        out = os.path.join(TMP, f"rc-out-{rc}-{workers}")
        with hs.StoreReader(store) as r:
            r.unpack(out)
        same_tree(src, out)
    assert open(stores[True, 1], "rb").read() == open(stores[True, 4], "rb").read()
    assert sizes[True, 1] < sizes[False, 1] * 0.85, sizes
    saved = hs._zlib_state
    try:
        hs._zlib_state = False                   # a Python whose zlib is zlib-ng
        out = os.path.join(TMP, "rc-out-port")
        with hs.StoreReader(stores[True, 1]) as r:
            r.unpack(out)
            assert r.verify() == len(files)
        same_tree(src, out)
        assert hs.rebuild_recipe(files["a.zip"]) is None       # and it does not write recipes
    finally:
        hs._zlib_state = saved
    rec = hs.rebuild_recipe(files["doc/paper.pdf"])
    assert rec is not None and hs.rebuild_file(rec, len(files["doc/paper.pdf"])) == files["doc/paper.pdf"]
    assert hs.struct.unpack_from("<I", rec, 4)[0] == 5     # copy, stream, copy, stream, copy (Z_RLE stream kept)
    assert hs.rebuild_recipe(files["odd.gz"]) is None
    assert hs.rebuild_recipe(files["notes.txt"]) is None


@check("--recompress blocks: damage, bad sizes and inflate bombs are refused")
def _():
    c = hs.BlockCodec(recompress=True)
    f = deflate_docs(2)["b.zip"]
    payload = hs._encode_pack([f])
    block, info = c.encode(payload, hs.FLAG_MEDIA)
    assert info["codec"] == hs.CODEC_EXT, info
    hdr, body = block[:hs.HDR.size], block[hs.HDR.size:]
    assert hs.BlockCodec().decode_block(hdr, body, 0)[0] == payload
    magic, flags, olen, _, crc = hs.HDR.unpack(hdr)
    def refused(fl, ol, bad):
        try:
            c.decode_block(hs.HDR.pack(magic, fl, ol, len(bad), crc), bad, 0)
        except hs.IntegrityError:
            return True
        return False
    for i in (12, len(body) // 2, len(body) - 3):
        flipped = bytearray(body); flipped[i] ^= 0x22
        assert refused(flags, olen, bytes(flipped)), i
    assert refused(flags, olen, body[:len(body) // 2]) and refused(flags, olen, b"")
    assert refused(flags & ~hs.FLAG_MEDIA, olen, body)
    assert refused(flags, olen - 1, body) and refused(flags, hs.WHOLE_MEDIA_MAX + 9, body)
    assert refused(flags, olen, b"\x02" + body[1:])                  # unknown transform
    zc = hs.zstd.ZstdCompressor(level=3)
    def ext(recipe, claimed=None):
        return b"\x01" + hs.struct.pack("<Q", len(recipe) if claimed is None else claimed) + zc.compress(recipe)
    assert refused(flags, olen, ext(b"x" * 100, hs.REBUILD_MAX + 1))
    # A recipe that inflates to 200 MB from a 1 MB file must not be accepted
    # unless its declared sizes add up; a forged table is refused before any
    # deflate work.
    bad = hs.REBUILD_MAGIC + hs.struct.pack("<I", 1) + hs.struct.pack("<B5BII", 1, 0, 6, 8, 15, 0, 1000, 10) + b"a" * 1000
    assert refused(flags, 8 + 11, ext(bad)) and refused(flags, 8 + 10, ext(bad))
    bad = hs.REBUILD_MAGIC + hs.struct.pack("<I", 1) + hs.struct.pack("<B5BII", 1, 0, 0, 8, 15, 0, 10, 10) + b"a" * 10
    assert refused(flags, 8 + 10, ext(bad))                          # level 0 is not a setting it writes
    big = os.path.join(TMP, "bomb.zip")
    import zipfile
    with zipfile.ZipFile(big, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("zeros", b"\0" * (4 << 20))
    saved = hs.REBUILD_MAX
    try:
        hs.REBUILD_MAX = 2 << 20                 # writer skips streams that inflate past the limit
        assert hs.rebuild_recipe(open(big, "rb").read()) is None
    finally:
        hs.REBUILD_MAX = saved
    assert hs.rebuild_recipe(open(big, "rb").read()) is not None


@check("--filters tries delta strides 6 and 8 (16-bit RGB / RGBA samples)")
def _():
    import numpy as np
    y, x = np.mgrid[0:300, 0:400]
    img = np.stack([np.sin(x / 37.0 + c) * 20000 + 30000 + y * 15 for c in range(4)], -1).astype("<u2")
    for ch, stride in ((3, 6), (4, 8)):
        data = img[..., :ch].tobytes()
        block, info = hs.BlockCodec(filters=True).encode(hs._encode_pack([data]), 0)
        assert info["codec"] == hs.CODEC_DELTA and block[hs.HDR.size] == stride, (ch, info, block[hs.HDR.size])


@check("store text cannot drive the terminal in `list`")
def _():
    assert hs._printable("plain label") == "plain label"
    out = hs._printable("x\x1b]0;owned\x07\r\nhidden")
    assert "\x1b" not in out and "\r" not in out and "\x07" not in out and "\\x1b" in out


@check("a failed pack keeps the existing store; the store is never read into itself")
def _():
    src = os.path.join(TMP, "atomic"); tree(src, {"a.txt": text(50_000, 21)})
    store = os.path.join(TMP, "atomic.hcs")
    w = hs.StoreWriter(store); w.add_tree(src); w.close()
    before = open(store, "rb").read()
    w = hs.StoreWriter(store)
    assert open(store, "rb").read() == before         # not truncated while the new one is written
    w.abort()
    assert open(store, "rb").read() == before and not os.path.exists(store + ".hcs-partial")
    inner = os.path.join(src, "self.hcs")
    for append in (False, True, True):
        w = hs.StoreWriter(inner, append=append); w.add_tree(src); w.close()
    with hs.StoreReader(inner) as r:
        assert [[e.path for e in s.entries] for s in r.snapshots] == [["a.txt"]] * 3


@check("unreadable store errors are reported, not a traceback")
def _():
    bad = os.path.join(TMP, "missing-dir", "nope.hcs")
    assert hs.main(["verify", bad]) == 1


if __name__ == "__main__":
    shutil.rmtree(TMP, ignore_errors=True)
    print(f"\nall {len(passed)} checks passed")
