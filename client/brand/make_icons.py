"""Generate SektoNovaConnect icons and logos from the Sektora brand images (run by hand, needs Pillow).

Usage:
    python client/brand/make_icons.py <brand_dir>

<brand_dir> holds sektora-mark-{acik,koyu}-zemin.png and sektora-logo-{acik,koyu}-zemin.png
(transparent PNGs; "acik zemin" = dark artwork for light backgrounds). The product mark follows the
Sektora Cloud logo: the S with a round badge at the lower right. SektoNovaConnect's badge shows two screens
with connection arrows; the staff build (SektoNovaConnectPersonel, D-031) adds a person below them.
Outputs go to client/brand/<build>/ and are committed, so the CI build does not need Pillow.
prepare.py copies them into the RustDesk tree.
"""

from __future__ import annotations

import sys
from pathlib import Path

from PIL import Image, ImageDraw

OUT = Path(__file__).resolve().parent
ICO_SIZES = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
LOGO_HEIGHT = 120  # shown at max 60 px high (common.dart _Logo); 2x for high-DPI screens

K = 4  # supersampling for the badge drawing
MARK_SIZE = 512
CYAN = (34, 211, 238, 255)  # Sektora Cloud badge ring
BADGE_DARK = (34, 34, 39, 255)
BADGE_LIGHT = (248, 250, 252, 255)
CYAN_DARK = (8, 145, 178, 255)  # lines on the light badge, readable on white
CX, CY, R = 372 * K, 380 * K, 118 * K  # badge position in the 512 px mark, as in Sektora Cloud
RING = 9 * K
LW = 8 * K


def trim(img: Image.Image) -> Image.Image:
    box = img.getbbox()
    if box is None:
        raise ValueError("image is fully transparent")
    return img.crop(box)


def _monitor(d: ImageDraw.ImageDraw, x: int, y: int, w: int, h: int, color) -> None:
    d.rounded_rectangle((x, y, x + w, y + h), radius=7 * K, outline=color, width=LW)
    sx = x + w // 2
    d.line((sx, y + h, sx, y + h + 12 * K), fill=color, width=LW)
    d.line((sx - 16 * K, y + h + 14 * K, sx + 16 * K, y + h + 14 * K), fill=color, width=LW)


def _arrows(d: ImageDraw.ImageDraw, x0: int, x1: int, y: int, color) -> None:
    a, gap, w = 8 * K, 9 * K, int(LW * 0.75)
    d.line((x0, y - gap, x1, y - gap), fill=color, width=w)
    d.polygon([(x1 + 2 * K, y - gap), (x1 - a, y - gap - a), (x1 - a, y - gap + a)], fill=color)
    d.line((x0, y + gap, x1, y + gap), fill=color, width=w)
    d.polygon([(x0 - 2 * K, y + gap), (x0 + a, y + gap - a), (x0 + a, y + gap + a)], fill=color)


def _person(d: ImageDraw.ImageDraw, cx: int, top: int, color) -> None:
    hr = 17 * K
    d.ellipse((cx - hr, top, cx + hr, top + 2 * hr), outline=color, width=LW)
    bw, bh = 38 * K, 28 * K
    btop = top + 2 * hr + 6 * K
    d.chord((cx - bw, btop, cx + bw, btop + 2 * bh), 180, 360, outline=color, width=LW)


def _badge(staff: bool, light: bool) -> Image.Image:
    fill, line = (BADGE_LIGHT, CYAN_DARK) if light else (BADGE_DARK, CYAN)
    size = MARK_SIZE * K
    img = Image.new("RGBA", (size, size))
    d = ImageDraw.Draw(img)
    d.ellipse((CX - R, CY - R, CX + R, CY + R), fill=CYAN)
    d.ellipse((CX - R + RING, CY - R + RING, CX + R - RING, CY + R - RING), fill=fill)
    mw, mh = ((56, 40) if staff else (66, 48))
    mw, mh = mw * K, mh * K
    gap = (30 if staff else 34) * K
    top = CY - (68 if staff else 34) * K
    lx, rx = CX - mw - gap // 2, CX + gap // 2
    _monitor(d, lx, top, mw, mh, line)
    _monitor(d, rx, top, mw, mh, line)
    _arrows(d, lx + mw + 5 * K, rx - 5 * K, top + mh // 2, line)
    if staff:
        _person(d, CX, top + mh + 30 * K, line)
    return img


def product_mark(s_mark: Image.Image, staff: bool, light: bool) -> Image.Image:
    """512 px S + badge; light = artwork for light backgrounds."""
    size = MARK_SIZE * K
    s = trim(s_mark).resize((292 * K, 470 * K), Image.LANCZOS)  # Sektora Cloud proportions
    canvas = Image.new("RGBA", (size, size))
    canvas.alpha_composite(s, (34 * K, 20 * K))
    canvas.alpha_composite(_badge(staff, light))
    return canvas.resize((MARK_SIZE, MARK_SIZE), Image.LANCZOS)


def app_icon(mark: Image.Image, size: int = 1024) -> Image.Image:
    """Product mark on a white rounded square, readable on both light and dark taskbars."""
    icon = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    ImageDraw.Draw(icon).rounded_rectangle(
        (0, 0, size - 1, size - 1), radius=size // 5, fill=(255, 255, 255, 255)
    )
    m = trim(mark)
    target = int(size * 0.84)
    scale = target / max(m.size)
    m = m.resize((round(m.width * scale), round(m.height * scale)), Image.LANCZOS)
    icon.alpha_composite(m, ((size - m.width) // 2, (size - m.height) // 2))
    return icon


def sektonova_word(word: Image.Image) -> Image.Image:
    """SEKTONOVA set from the SEKTORA wordmark (D-032): S, E, K, T, O and A are cut from it; N and V, which it lacks,
    are drawn as plain strokes with the wordmark's stem width, height and colour."""
    alpha = word.getchannel("A")
    cols = [alpha.crop((x, 0, x + 1, word.height)).getbbox() is not None for x in range(word.width)]
    glyphs, start = [], None
    for x, on in enumerate(cols + [False]):
        if on and start is None:
            start = x
        elif not on and start is not None:
            glyphs.append(trim(word.crop((start, 0, x, word.height))))
            start = None
    if len(glyphs) != 7:
        raise ValueError(f"expected the 7 letters of SEKTORA, found {len(glyphs)}")
    s, e, k, t, o, _r, a = glyphs
    h = max(g.height for g in glyphs)
    gaps = [b - a_ for a_, b in zip(
        [i for i in range(1, len(cols)) if cols[i - 1] and not cols[i]],
        [i for i in range(1, len(cols)) if not cols[i - 1] and cols[i]])]
    gap = round(sum(gaps) / len(gaps))
    # stem width and colour from the T's vertical stroke
    mid = t.crop((0, t.height // 2, t.width, t.height // 2 + 1)).getchannel("A")
    xs = [x for x in range(t.width) if mid.getpixel((x, 0)) > 128]
    stem = xs[-1] - xs[0] + 1
    px = [p for p in getattr(t, "get_flattened_data", t.getdata)() if p[3] > 200]
    color = tuple(sum(p[i] for p in px) // len(px) for i in range(3)) + (255,)

    def stroke_letter(width: int, polys) -> Image.Image:
        big = Image.new("RGBA", (width * K, h * K))
        d = ImageDraw.Draw(big)
        for poly in polys:
            d.polygon([(x * K, y * K) for x, y in poly], fill=color)
        return big.resize((width, h), Image.LANCZOS)

    wn = round(o.width * 0.82)
    dn = stem * (1 + (wn / h) ** 2) ** 0.5 * 0.9
    n = stroke_letter(wn, [[(0, 0), (stem, 0), (stem, h), (0, h)],
                           [(wn - stem, 0), (wn, 0), (wn, h), (wn - stem, h)],
                           [(0, 0), (dn, 0), (wn, h), (wn - dn, h)]])
    wv = a.width
    dv = stem * (1 + (wv / (2 * h)) ** 2) ** 0.5
    v = stroke_letter(wv, [[(0, 0), (dv, 0), (wv / 2 + dv / 2, h), (wv / 2 - dv / 2, h)],
                           [(wv - dv, 0), (wv, 0), (wv / 2 + dv / 2, h), (wv / 2 - dv / 2, h)]])
    letters = [s, e, k, t, o, n, o, v, a]
    out = Image.new("RGBA", (sum(g.width for g in letters) + gap * (len(letters) - 1), h))
    x = 0
    for g in letters:
        out.alpha_composite(g, (x, h - g.height))
        x += g.width + gap
    return out


def horizontal_logo(logo: Image.Image, mark: Image.Image) -> Image.Image:
    """Product mark left of the SEKTONOVA word (from the stacked logo), so it fits the 300x60 header slot."""
    logo = trim(logo)
    alpha = logo.getchannel("A")
    rows = [alpha.crop((0, y, logo.width, y + 1)).getbbox() is not None for y in range(logo.height)]
    # The widest transparent row band separates the S from the word.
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
    word = sektonova_word(trim(logo.crop((0, best[1], logo.width, logo.height))))
    mark = trim(mark)
    mark = mark.resize((round(mark.width * LOGO_HEIGHT / mark.height), LOGO_HEIGHT), Image.LANCZOS)
    word_h = round(LOGO_HEIGHT * 0.42)
    word = word.resize((round(word.width * word_h / word.height), word_h), Image.LANCZOS)
    gap = LOGO_HEIGHT // 5
    out = Image.new("RGBA", (mark.width + gap + word.width, LOGO_HEIGHT), (0, 0, 0, 0))
    out.alpha_composite(mark, (0, 0))
    out.alpha_composite(word, (mark.width + gap, (LOGO_HEIGHT - word_h) // 2))
    return out


# Android launcher icons (flutter/android/app/src/main/res/mipmap-*): legacy and round icons in dp*density,
# the adaptive-icon foreground is 108 dp with the visible part inside the central 66 dp.
ANDROID_DENSITIES = {"mdpi": 1, "hdpi": 1.5, "xhdpi": 2, "xxhdpi": 3, "xxxhdpi": 4}


def round_icon(mark: Image.Image, size: int = 1024) -> Image.Image:
    icon = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    ImageDraw.Draw(icon).ellipse((0, 0, size - 1, size - 1), fill=(255, 255, 255, 255))
    m = trim(mark)
    scale = int(size * 0.66) / max(m.size)
    m = m.resize((round(m.width * scale), round(m.height * scale)), Image.LANCZOS)
    icon.alpha_composite(m, ((size - m.width) // 2, (size - m.height) // 2))
    return icon


def adaptive_foreground(mark: Image.Image, size: int = 1080) -> Image.Image:
    fg = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    m = trim(mark)
    scale = int(size * 60 / 108) / max(m.size)
    m = m.resize((round(m.width * scale), round(m.height * scale)), Image.LANCZOS)
    fg.alpha_composite(m, ((size - m.width) // 2, (size - m.height) // 2))
    return fg


def status_icon(s_mark: Image.Image, size: int = 384) -> Image.Image:
    """White S silhouette for the notification bar (Android draws only the alpha channel)."""
    m = trim(s_mark)
    scale = int(size * 0.9) / max(m.size)
    m = m.resize((round(m.width * scale), round(m.height * scale)), Image.LANCZOS)
    out = Image.new("RGBA", (size, size), (255, 255, 255, 0))
    white = Image.new("RGBA", m.size, (255, 255, 255, 255))
    white.putalpha(m.getchannel("A"))
    out.alpha_composite(white, ((size - m.width) // 2, (size - m.height) // 2))
    return out


def write_android(out: Path, mark: Image.Image, s_mark: Image.Image) -> None:
    square, circle = app_icon(mark), round_icon(mark)
    fg, stat = adaptive_foreground(mark), status_icon(s_mark)
    for density, f in ANDROID_DENSITIES.items():
        d = out / f"mipmap-{density}"
        d.mkdir(parents=True, exist_ok=True)
        for img, dp, name in ((square, 48, "ic_launcher"), (circle, 48, "ic_launcher_round"),
                              (fg, 108, "ic_launcher_foreground"), (stat, 24, "ic_stat_logo")):
            px = round(dp * f)
            img.resize((px, px), Image.LANCZOS).save(d / f"{name}.png")


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    src = Path(sys.argv[1])
    for build, staff in (("customer", False), ("staff", True)):
        out = OUT / build
        out.mkdir(exist_ok=True)
        marks = {}
        for theme, name in (("light", "acik"), ("dark", "koyu")):
            s_mark = Image.open(src / f"sektora-mark-{name}-zemin.png").convert("RGBA")
            marks[theme] = product_mark(s_mark, staff, light=theme == "light")
            marks[theme].save(out / f"mark-{name}-zemin-512.png")
            logo = Image.open(src / f"sektora-logo-{name}-zemin.png").convert("RGBA")
            horizontal_logo(logo, marks[theme]).save(out / f"logo_{theme}.png")
        icon = app_icon(marks["light"])
        icon.save(out / "icon.png")
        icon.save(out / "icon.ico", sizes=ICO_SIZES)
        icon.save(out / "tray-icon.ico", sizes=[(32, 32)])
        print(f"Wrote {build} icons and logos to {out}")
        if not staff:
            # the Android app (prepare.py --build android) is the SektoNovaConnect controller
            s_mark = Image.open(src / "sektora-mark-acik-zemin.png").convert("RGBA")
            write_android(OUT / "android", marks["light"], s_mark)
            print(f"Wrote Android launcher icons to {OUT / 'android'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
