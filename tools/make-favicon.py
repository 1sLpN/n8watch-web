#!/usr/bin/env python3
"""Favicon of n8watch: the pixel crescent of the logo with a star, on the dark background of the console.

  python3 tools/make-favicon.py

Writes core/assets/n8watch-icon.svg (embedded by the HTML report) and, for the console, n8web/static/favicon.svg,
favicon.ico (16/32/48), favicon-32.png and apple-touch-icon.png (180). The pixel grid is 16 x 16, so 16, 32 and 48 px
are pixel-exact.
"""
from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
BG, MOON, STAR = (11, 16, 24), (255, 255, 175), (0, 255, 215)
# 12 x 12 pixels, placed at (2, 2) on the 16 x 16 grid; M = crescent, S = star
ART = [
    "....MMMM....",
    "..MMMMM.....",
    ".MMMM.......",
    ".MMM....S...",
    "MMM....SSS..",
    "MMM.....S...",
    "MMM.........",
    "MMM.........",
    ".MMM....S...",
    ".MMMM.......",
    "..MMMMM.....",
    "....MMMM....",
]
CELLS = [(x + 2, y + 2, ch) for y, row in enumerate(ART) for x, ch in enumerate(row) if ch != "."]


def svg() -> str:
    rects = "".join(f'<rect x="{x}" y="{y}" width="1" height="1" fill="{"#ffffaf" if c == "M" else "#00ffd7"}"/>'
                    for x, y, c in CELLS)
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" shape-rendering="crispEdges">'
            '<rect width="16" height="16" rx="3" fill="#0b1018"/>' + rects + "</svg>\n")


def png(size: int, pad: int = 0, round_: bool = True) -> Image.Image:
    inner = size - 2 * pad
    s = inner / 16
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((pad, pad, pad + inner - 1, pad + inner - 1), radius=round(3 * s) if round_ else 0, fill=BG + (255,))
    for x, y, c in CELLS:
        x0, y0 = pad + round(x * s), pad + round(y * s)
        d.rectangle((x0, y0, pad + round((x + 1) * s) - 1, pad + round((y + 1) * s) - 1), fill=(MOON if c == "M" else STAR) + (255,))
    return img


def main() -> None:
    text = svg()
    (ROOT / "core" / "assets" / "n8watch-icon.svg").write_text(text)
    st = ROOT / "n8web" / "static"
    (st / "favicon.svg").write_text(text)
    png(32).save(st / "favicon-32.png")
    png(180, round_=False).save(st / "apple-touch-icon.png")   # iOS rounds the corners itself
    png(48).save(st / "favicon.ico", format="ICO", sizes=[(16, 16), (32, 32), (48, 48)], append_images=[png(16), png(32)])
    print("[+] favicon written:", ", ".join(p.name for p in sorted(st.glob("*favicon*")) + [st / "apple-touch-icon.png"]))


if __name__ == "__main__":
    main()
