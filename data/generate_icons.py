#!/usr/bin/env python3
"""Generate the six Sealbox hicolor PNG icons using only Python's standard library."""

from __future__ import annotations

import math
import struct
import zlib
from pathlib import Path

SIZES = (16, 32, 48, 64, 128, 256)
BASE = Path(__file__).parent / "icons" / "hicolor"


def chunk(kind: bytes, data: bytes) -> bytes:
    body = kind + data
    return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)


def png(size: int) -> bytes:
    slate = (35, 48, 63, 255)
    light = (139, 165, 190, 255)
    pixels = bytearray()
    radius = size * 0.21
    cx, cy = size / 2, size / 2
    scale = size / 256
    for y in range(size):
        pixels.append(0)
        for x in range(size):
            px, py = x + 0.5, y + 0.5
            qx = max(abs(px - cx) - (cx - radius), 0)
            qy = max(abs(py - cy) - (cy - radius), 0)
            rounded = qx * qx + qy * qy <= radius * radius
            # A centered keyhole: circular bow with a short tapered stem.
            hx, hy = (px - cx) / scale, (py - cy) / scale
            ring = (hx * hx + (hy + 24) ** 2 <= 42 ** 2 and hy <= -4)
            stem = abs(hx) <= 15 and -3 <= hy <= 52
            tip = abs(hx) <= max(0, 15 - (hy - 52) * 0.25) and 52 < hy <= 80
            color = light if rounded and (ring or stem or tip) else slate if rounded else (0, 0, 0, 0)
            pixels.extend(color)
    header = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(bytes(pixels), 9)) + chunk(b"IEND", b"")


for icon_size in SIZES:
    directory = BASE / f"{icon_size}x{icon_size}" / "apps"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "sealbox.png").write_bytes(png(icon_size))
