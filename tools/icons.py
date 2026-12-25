"""Draws the extension's icons from the same pixels as internal/webui/static/icon.svg.

Usage: python3 extension/icons.py (needs Pillow). A closed vault has the hat in grey.
"""
import re
from pathlib import Path

from PIL import Image

here = Path(__file__).parent
svg = (here / "../internal/webui/static/icon.svg").read_text()
grey = {"#4a3f8f": "#545c80", "#c7303e": "#3a4060", "#f1effc": "#c9cede", "#ffe45e": "#9aa1bd"}

for name, colours in (("icon", {}), ("locked", grey)):
    art = Image.new("RGB", (16, 16))
    for fill, path in re.findall(r'<path fill="(#\w+)" d="([^"]+)"', svg):
        for rect in re.findall(r"M(\d+) (\d+)h(\d+)v(\d+)", path):  # the icon is all rectangles
            x, y, w, h = map(int, rect)
            art.paste(colours.get(fill, fill), (x, y, x + w, y + h))
    for size in (16, 32) if name == "locked" else (16, 32, 48, 128):
        art.resize((size, size), Image.NEAREST).save(here / f"{name}-{size}.png")
