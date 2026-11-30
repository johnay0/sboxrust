#!/usr/bin/env python3
"""Draws the sboxrust icon (an isometric box on a gradient tile) without any imaging library.

Writes assets/icon.png (512px), assets/icon.ico (16-256px PNG entries) and assets/icon.icns.
Run from the repository root: python3 scripts/make-icons.py
"""
import math
import struct
import zlib
from pathlib import Path

SS = 4  # supersampling per axis


def lerp(a, b, t):
    return a + (b - a) * t


def inside_rounded(x, y, size, r):
    cx = min(max(x, r), size - r)
    cy = min(max(y, r), size - r)
    return (x - cx) ** 2 + (y - cy) ** 2 <= r * r


def in_poly(x, y, pts):
    inside = False
    j = len(pts) - 1
    for i in range(len(pts)):
        xi, yi = pts[i]
        xj, yj = pts[j]
        if (yi > y) != (yj > y) and x < (xj - xi) * (y - yi) / (yj - yi) + xi:
            inside = not inside
        j = i
    return inside


def render(size):
    s = size
    r = s * 0.22
    c = s / 2
    h = s * 0.25  # half-width of the cube
    top = c - h * 1.05
    mid = c - h * 0.45
    bot = c + h * 1.2
    v = c + h * 0.15
    # Three faces of an isometric cube.
    faces = [
        ([(c, top), (c + h, mid - h * 0.05), (c, v - h * 0.1), (c - h, mid - h * 0.05)], (255, 255, 255, 250)),
        ([(c - h, mid - h * 0.05), (c, v - h * 0.1), (c, bot), (c - h, bot - h * 0.55)], (255, 255, 255, 200)),
        ([(c + h, mid - h * 0.05), (c, v - h * 0.1), (c, bot), (c + h, bot - h * 0.55)], (255, 255, 255, 150)),
    ]
    rows = []
    for py in range(s):
        row = bytearray()
        for px in range(s):
            acc = [0.0, 0.0, 0.0, 0.0]
            for sy in range(SS):
                for sx in range(SS):
                    x = px + (sx + 0.5) / SS
                    y = py + (sy + 0.5) / SS
                    if not inside_rounded(x, y, s, r):
                        continue
                    t = (x + y) / (2 * s)
                    col = [lerp(20, 88, t), lerp(184, 70, t), lerp(166, 220, t), 255.0]
                    for pts, (fr, fg, fb, fa) in faces:
                        if in_poly(x, y, pts):
                            a = fa / 255
                            col = [lerp(col[0], fr, a), lerp(col[1], fg, a), lerp(col[2], fb, a), 255.0]
                    for k in range(4):
                        acc[k] += col[k] if k < 3 else 255.0
            n = SS * SS
            alpha = acc[3] / n
            if alpha > 0:
                cov = acc[3] / 255
                row += bytes([int(acc[0] / cov), int(acc[1] / cov), int(acc[2] / cov), int(alpha)])
            else:
                row += b"\0\0\0\0"
        rows.append(bytes(row))
    return rows


def png(rows):
    s = len(rows)
    raw = b"".join(b"\0" + r for r in rows)

    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)

    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", s, s, 8, 6, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw, 9))
        + chunk(b"IEND", b"")
    )


def main():
    out = Path("assets")
    out.mkdir(exist_ok=True)
    images = {}
    for size in (16, 32, 48, 64, 128, 256, 512, 1024):
        images[size] = png(render(size))
        print("rendered", size)
    (out / "icon.png").write_bytes(images[512])
    # ICO with PNG entries.
    sizes = [16, 32, 48, 64, 128, 256]
    header = struct.pack("<HHH", 0, 1, len(sizes))
    offset = 6 + 16 * len(sizes)
    entries, blobs = b"", b""
    for sz in sizes:
        data = images[sz]
        entries += struct.pack("<BBBBHHII", sz % 256, sz % 256, 0, 0, 1, 32, len(data), offset)
        blobs += data
        offset += len(data)
    (out / "icon.ico").write_bytes(header + entries + blobs)
    # ICNS with PNG entries.
    types = [(b"icp4", 16), (b"icp5", 32), (b"icp6", 64), (b"ic07", 128), (b"ic08", 256), (b"ic09", 512), (b"ic10", 1024)]
    body = b"".join(t + struct.pack(">I", 8 + len(images[s])) + images[s] for t, s in types)
    (out / "icon.icns").write_bytes(b"icns" + struct.pack(">I", 8 + len(body)) + body)


if __name__ == "__main__":
    main()
