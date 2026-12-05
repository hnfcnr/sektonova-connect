"""Generate SektoraConnect icons and logos from the Sektora brand images (run by hand, needs Pillow).

Usage:
    python client/brand/make_icons.py <brand_dir>

<brand_dir> holds sektora-mark-{acik,koyu}-zemin.png and sektora-logo-{acik,koyu}-zemin.png
(transparent PNGs; "acik zemin" = dark artwork for light backgrounds). Outputs are written next to
this script and committed, so the CI build does not need Pillow. prepare.py copies them into
the RustDesk tree.
"""

from __future__ import annotations

import sys
from pathlib import Path

from PIL import Image, ImageDraw

OUT = Path(__file__).resolve().parent
ICO_SIZES = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
LOGO_HEIGHT = 120  # shown at max 60 px high (common.dart _Logo); 2x for high-DPI screens


def trim(img: Image.Image) -> Image.Image:
    box = img.getbbox()
    if box is None:
        raise ValueError("image is fully transparent")
    return img.crop(box)


def app_icon(mark: Image.Image, size: int = 1024) -> Image.Image:
    """Dark S mark on a white rounded square, readable on both light and dark taskbars."""
    icon = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    ImageDraw.Draw(icon).rounded_rectangle(
        (0, 0, size - 1, size - 1), radius=size // 5, fill=(255, 255, 255, 255)
    )
    m = trim(mark)
    target = int(size * 0.78)
    scale = target / max(m.size)
    m = m.resize((round(m.width * scale), round(m.height * scale)), Image.LANCZOS)
    icon.alpha_composite(m, ((size - m.width) // 2, (size - m.height) // 2))
    return icon


def horizontal_logo(logo: Image.Image) -> Image.Image:
    """Stacked logo (S above SEKTORA) -> S left of SEKTORA, so it fits the 300x60 header slot."""
    logo = trim(logo)
    alpha = logo.getchannel("A")
    rows = [alpha.crop((0, y, logo.width, y + 1)).getbbox() is not None for y in range(logo.height)]
    # The widest transparent row band separates the mark from the word.
    best, start = (0, 0), None
    for y, filled in enumerate(rows):
        if not filled and start is None:
            start = y
        elif filled and start is not None:
            if y - start > best[1] - best[0]:
                best = (start, y)
            start = None
    if best == (0, 0):
        raise ValueError("could not find the gap between mark and word")
    mark = trim(logo.crop((0, 0, logo.width, best[0])))
    word = trim(logo.crop((0, best[1], logo.width, logo.height)))
    mark = mark.resize((round(mark.width * LOGO_HEIGHT / mark.height), LOGO_HEIGHT), Image.LANCZOS)
    word_h = round(LOGO_HEIGHT * 0.42)
    word = word.resize((round(word.width * word_h / word.height), word_h), Image.LANCZOS)
    gap = LOGO_HEIGHT // 5
    out = Image.new("RGBA", (mark.width + gap + word.width, LOGO_HEIGHT), (0, 0, 0, 0))
    out.alpha_composite(mark, (0, 0))
    out.alpha_composite(word, (mark.width + gap, (LOGO_HEIGHT - word_h) // 2))
    return out


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    src = Path(sys.argv[1])
    dark_mark = Image.open(src / "sektora-mark-acik-zemin.png").convert("RGBA")
    icon = app_icon(dark_mark)
    icon.save(OUT / "icon.png")
    icon.save(OUT / "icon.ico", sizes=ICO_SIZES)
    icon.save(OUT / "tray-icon.ico", sizes=[(32, 32)])
    for theme, name in (("light", "acik"), ("dark", "koyu")):
        logo = Image.open(src / f"sektora-logo-{name}-zemin.png").convert("RGBA")
        horizontal_logo(logo).save(OUT / f"logo_{theme}.png")
    print(f"Wrote icons and logos to {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
