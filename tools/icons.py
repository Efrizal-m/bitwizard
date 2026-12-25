"""Draws the icons from the same pixels as internal/webui/static/icon.svg.

Usage: python3 tools/icons.py (needs Pillow). The web vault gets the ones for a phone's
home screen, and the extension those for its button, where a closed vault has a grey hat.
"""
import re
from pathlib import Path

from PIL import Image

root = Path(__file__).parent.parent
svg = (root / "internal/webui/static/icon.svg").read_text()
grey = {"#4a3f8f": "#545c80", "#c7303e": "#3a4060", "#f1effc": "#c9cede", "#ffe45e": "#9aa1bd"}

rects = [(fill, *map(int, rect))
         for fill, path in re.findall(r'<path fill="(#\w+)" d="([^"]+)"', svg)
         for rect in re.findall(r"M(\d+) (\d+)h(\d+)v(\d+)", path)]  # the icon is all rectangles


def draw(size, colours={}):
    art = Image.new("RGB", (16, 16))
    for fill, x, y, w, h in rects:
        art.paste(colours.get(fill, fill), (x, y, x + w, y + h))
    return art.resize((size, size), Image.NEAREST)


def draw_maskable(size):
    """The hat small enough to survive when a launcher cuts the icon into a circle."""
    (cover, *_), (spine, _, _, width, _), *hat = rects
    art = Image.new("RGB", (size, size), cover)
    art.paste(spine, (0, 0, size * width // 16, size))
    scale = size * 3 // 64
    left, right = min(x for _, x, *_ in hat), max(x + w for _, x, _, w, _ in hat)
    top, bottom = min(y for _, _, y, *_ in hat), max(y + h for _, _, y, _, h in hat)
    dx, dy = (size - (right - left) * scale) // 2 - left * scale, (size - (bottom - top) * scale) // 2 - top * scale
    for fill, x, y, w, h in hat:
        art.paste(fill, (dx + x * scale, dy + y * scale, dx + (x + w) * scale, dy + (y + h) * scale))
    return art


for size in (192, 512):
    draw(size).save(root / f"internal/webui/static/app/icon-{size}.png")
draw_maskable(512).save(root / "internal/webui/static/app/icon-maskable-512.png")
for size in (16, 32, 48, 128):
    draw(size).save(root / f"extension/icon-{size}.png")
for size in (16, 32):
    draw(size, grey).save(root / f"extension/locked-{size}.png")
