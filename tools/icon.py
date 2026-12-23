"""Draws res/app.ico: a cable coming in and branching off, on a dark tile.

Needs nothing but Python:  python tools/icon.py
Everything is given on a 32 x 32 grid and drawn by distance, so each size comes out sharp.
"""
import math
import os
import struct
import zlib

CYAN, VIOLET, WHITE = (31, 213, 255), (180, 108, 255), (232, 236, 244)


def arc(cx, cy, r, a0, a1, n=14):
    return [(cx + r * math.cos(math.radians(a0 + (a1 - a0) * i / n)), cy + r * math.sin(math.radians(a0 + (a1 - a0) * i / n))) for i in range(n + 1)]


# A trunk from top to bottom, and two branches that leave it and turn down.
TRUNK = [(9.5, 6.0), (9.5, 26.0)]
UPPER = [(9.5, 11.0)] + arc(18.0, 16.0, 5.0, -90, 0) + [(23.0, 26.0)]
LOWER = [(9.5, 18.0)] + arc(13.2, 21.0, 3.0, -90, 0) + [(16.2, 26.0)]
LINES = [(UPPER, VIOLET), (LOWER, VIOLET), (TRUNK, CYAN)]
ENDS = [((9.5, 26.0), CYAN), ((16.2, 26.0), VIOLET), ((23.0, 26.0), VIOLET)]


def to_line(px, py, pts):
    best = 1e9
    for (x0, y0), (x1, y1) in zip(pts, pts[1:]):
        dx, dy = x1 - x0, y1 - y0
        t = max(0.0, min(1.0, ((px - x0) * dx + (py - y0) * dy) / (dx * dx + dy * dy or 1)))
        best = min(best, math.hypot(px - x0 - t * dx, py - y0 - t * dy))
    return best


def over(dst, src, a):
    r, g, b, d = dst
    out = a + d * (1 - a)
    if out <= 0:
        return (0, 0, 0, 0)
    return tuple((s * a + c * d * (1 - a)) / out for s, c in zip(src, (r, g, b))) + (out,)


def pixel(x, y, px):
    """The colour at (x, y); px is how wide a pixel is on the grid."""
    cover = lambda d: max(0.0, min(1.0, 0.5 - d / px))
    qx, qy = abs(x - 16) - 8.5, abs(y - 16) - 8.5  # a tile of 31 with corners of 7
    tile = math.hypot(max(qx, 0), max(qy, 0)) + min(max(qx, qy), 0) - 7.0
    c = (0, 0, 0, 0.0)
    shade = y / 32
    c = over(c, (20 - 11 * shade, 25 - 14 * shade, 36 - 21 * shade), cover(tile))
    c = over(c, (51, 64, 92), cover(abs(tile + 0.5) - 0.5) * 0.9)
    wide = max(1.25, px * 0.72)  # never thinner than a pixel and a half
    for pts, rgb in LINES:
        d = to_line(x, y, pts)
        if px < 1:
            c = over(c, rgb, 0.22 * max(0.0, 1 - max(0.0, d - wide) / 3.2) ** 2 * cover(tile))
        c = over(c, rgb, cover(d - wide))
    if px <= 0.8:
        for (ex, ey), rgb in ENDS:
            d = math.hypot(x - ex, y - ey)
            c = over(c, rgb, cover(d - 2.5))
            c = over(c, WHITE, cover(d - 1.15))
    return c


def render(n):
    k = 4 if n < 64 else 2
    px = 32 / n
    rows = []
    for j in range(n):
        row = []
        for i in range(n):
            acc = [0.0, 0.0, 0.0, 0.0]
            for v in range(k):
                for u in range(k):
                    r, g, b, a = pixel((i + (u + 0.5) / k) * px, (j + (v + 0.5) / k) * px, px / k * 1.4)
                    acc[0] += r * a
                    acc[1] += g * a
                    acc[2] += b * a
                    acc[3] += a
            a = acc[3]
            row.append(tuple(min(255, max(0, round(c / a))) if a else 0 for c in acc[:3]) + (min(255, round(a / (k * k) * 255)),))
        rows.append(row)
    return rows


def png(rows):
    n = len(rows)
    raw = b"".join(b"\0" + bytes(c for p in row for c in p) for row in rows)
    chunk = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", n, n, 8, 6, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")


def dib(rows):
    n = len(rows)
    head = struct.pack("<IiiHHIIiiII", 40, n, n * 2, 1, 32, 0, 0, 0, 0, 0, 0)
    body = b"".join(bytes((b, g, r, a)) for row in reversed(rows) for r, g, b, a in row)
    return head + body + b"\0" * (((n + 31) // 32) * 4 * n)


def main():
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
    images = []
    for n in (16, 20, 24, 32, 40, 48, 64, 128, 256):
        rows = render(n)
        images.append((n, png(rows) if n == 256 else dib(rows)))
        if n == 256:
            open(os.path.join(root, "res", "icon.png"), "wb").write(png(rows))
    at = 6 + 16 * len(images)
    out = struct.pack("<HHH", 0, 1, len(images))
    for n, data in images:
        out += struct.pack("<BBBBHHII", n % 256, n % 256, 0, 0, 1, 32, len(data), at)
        at += len(data)
    open(os.path.join(root, "res", "app.ico"), "wb").write(out + b"".join(d for _, d in images))


main()
