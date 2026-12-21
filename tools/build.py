"""Builds dist/wifi-scan.exe: one file, own window, nothing to install.
    pip install pyinstaller pywebview
    python tools/build.py
Then checks the .exe for anything that could identify the builder (see check_exe)."""
import math, os, re, struct, subprocess, sys, zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD, DIST = os.path.join(ROOT, "build"), os.path.join(ROOT, "dist")


# ---------- icon: drawn here so the repo holds no binary image ----------

def _png(size, px):
    raw = b"".join(b"\x00" + bytes(px[y * size * 4:(y + 1) * size * 4]) for y in range(size))
    chunk = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")


def _draw(size, ss=3):
    """Blue rounded tile with a white wifi symbol, supersampled for smooth edges."""
    px = bytearray(size * size * 4)
    s = size / 256
    r_tile, cx, cy = 56 * s, 128 * s, 184 * s
    rings = [(44 * s, 0), (84 * s, 0), (124 * s, 0)]
    half = 11 * s
    for y in range(size):
        for x in range(size):
            tile = white = 0
            for sy in range(ss):
                for sx in range(ss):
                    fx, fy = x + (sx + .5) / ss, y + (sy + .5) / ss
                    dx, dy = max(r_tile - fx, 0, fx - (size - r_tile)), max(r_tile - fy, 0, fy - (size - r_tile))
                    if dx * dx + dy * dy > r_tile * r_tile:
                        continue
                    tile += 1
                    d = math.hypot(fx - cx, fy - cy)
                    ang = math.degrees(math.atan2(cx - fx, cy - fy))
                    if d < 15 * s or (abs(ang) < 46 and any(abs(d - r) < half for r, _ in rings[1:]) or (abs(ang) < 46 and abs(d - rings[0][0]) < half and d > 30 * s)):
                        white += 1
            n = ss * ss
            if not tile:
                continue
            t = (x + y) / (2 * size)  # gradient #2563eb -> #0ea5e9
            base = [int(37 + (14 - 37) * t), int(99 + (165 - 99) * t), int(235 + (233 - 235) * t)]
            w = white / tile
            i = (y * size + x) * 4
            px[i:i + 4] = bytes([int(base[0] + (255 - base[0]) * w), int(base[1] + (255 - base[1]) * w), int(base[2] + (255 - base[2]) * w), int(255 * tile / n)])
    return _png(size, px)


def make_icon(path):
    imgs = [(sz, _draw(sz)) for sz in (256, 48, 32, 16)]
    head = struct.pack("<HHH", 0, 1, len(imgs))
    off, dirs, blobs = 6 + 16 * len(imgs), b"", b""
    for sz, data in imgs:
        dirs += struct.pack("<BBBBHHII", sz % 256, sz % 256, 0, 0, 1, 32, len(data), off)
        blobs += data
        off += len(data)
    with open(path, "wb") as f:
        f.write(head + dirs + blobs)


# ---------- privacy check of the finished .exe ----------

def check_exe(exe):
    """Unpacks the bundle (PyInstaller compresses it, so plain grep misses things) and looks for personal paths and words."""
    import marshal
    from PyInstaller.archive.readers import CArchiveReader, ZlibArchiveReader
    words = []
    try:
        gd = subprocess.check_output(["git", "rev-parse", "--git-dir"], cwd=ROOT, text=True).strip()
        with open(os.path.join(ROOT, gd, "privacy", "denylist.txt"), encoding="utf-8") as f:
            words = [l.strip().lower() for l in f if l.strip() and not l.startswith("#")]
    except (OSError, subprocess.CalledProcessError):
        print("  (no denylist found; checking paths and user name only)")
    user = (os.environ.get("USERNAME") or os.environ.get("USER") or "").lower()
    # our own files get the full denylist; third-party files (identical in every Python install) only the
    # builder's user name and home paths, since common words turn up there by chance (Unicode names, locales)
    own = lambda n: n in ("app",) or n.startswith(("PYZ.pyz:netscan", "ui\\", "ui/"))
    pats = [re.compile(rb"(?i)[a-z]:[\\/]+users[\\/]+" + re.escape(user.encode())), re.compile(rb"(?i)/home/" + re.escape(user.encode()) + rb"/")] if user else []
    blobs = []
    arc = CArchiveReader(exe)
    for name in arc.toc:
        try:
            data = arc.extract(name)
        except Exception:
            continue
        if not data:
            continue
        if not name.lower().endswith(".pyz"):  # the .pyz itself is compressed; its modules are added below
            blobs.append((name, data))
        if name.lower().endswith(".pyz"):  # python modules: a second, zlib-compressed archive inside
            import tempfile
            with tempfile.NamedTemporaryFile(delete=False, suffix=".pyz") as t:
                t.write(data)
            try:
                z = ZlibArchiveReader(t.name)
                for mod in z.toc:
                    try:
                        obj = z.extract(mod, raw=True)
                    except TypeError:
                        obj = z.extract(mod)
                    obj = obj if isinstance(obj, (bytes, bytearray)) else marshal.dumps(obj)
                    blobs.append((f"{name}:{mod}", obj))
            finally:
                os.unlink(t.name)
    bad = set()
    for name, data in blobs:
        low = data.lower()
        for p in pats:
            for m in p.finditer(data):
                bad.add((name, m.group(0)[:80].decode("latin-1")))
        for enc in ("utf-8", "utf-16-le"):
            if user and len(user) > 2 and re.search(rb"(?<![a-z0-9_])" + re.escape(user.encode(enc)) + rb"(?![a-z0-9_])", low):
                bad.add((name, f"your user name ({enc})"))
        for w in words if own(name) else []:
            for enc in ("utf-8", "utf-16-le"):
                if re.search(rb"(?<![a-z0-9_])" + re.escape(w.encode(enc)) + rb"(?![a-z0-9_])", low):
                    bad.add((name, f"denylisted word ({enc})"))
    return sorted(bad), len(blobs)


def main():
    os.makedirs(BUILD, exist_ok=True)
    ico = os.path.join(BUILD, "icon.ico")
    print("Drawing icon…")
    make_icon(ico)
    print("Building (about a minute)…")
    cmd = [sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--onefile", "--windowed", "--name", "wifi-scan",
           "--icon", ico, "--add-data", f"{os.path.join(ROOT, 'ui')}{os.pathsep}ui", "--distpath", DIST, "--workpath", BUILD,
           "--specpath", BUILD, "--log-level", "WARN", os.path.join(ROOT, "app.py")]
    subprocess.check_call(cmd, cwd=ROOT)
    exe = os.path.join(DIST, "wifi-scan.exe")
    print(f"Built {exe} ({os.path.getsize(exe) / 1e6:.1f} MB)\nChecking it for personal data…")
    bad, n = check_exe(exe)
    if bad:
        print(f"  FOUND {len(bad)} problem(s) in {n} parts. Don't publish this build:")
        for name, what in bad[:40]:
            print(f"    {name}: {what}")
        sys.exit(1)
    print(f"  clean ({n} parts checked)")


if __name__ == "__main__":
    main()
