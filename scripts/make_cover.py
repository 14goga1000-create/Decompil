"""Генератор обложки для релизов Decompil (1600x900 PNG)."""

from __future__ import annotations

import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter, ImageFont

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "assets"
FONTS = Path(r"C:\Windows\Fonts")

BG = (14, 17, 22)
PANEL = (11, 15, 21)
BORDER = (27, 35, 51)
ACCENT = (91, 141, 239)
TEXT = (215, 221, 232)
MUTED = (118, 128, 150)
DIM = (85, 96, 119)

CODE = [
    [("using", "#7aa2f7"), (" System", TEXT), (";", MUTED)],
    [],
    [("namespace", "#7aa2f7"), (" HelloDecomp", "#e0af68")],
    [("{", MUTED)],
    [("    internal class", "#7aa2f7"), (" Program", "#e0af68")],
    [("    {", MUTED)],
    [("        private static void", "#7aa2f7"), (" Main", "#9ece6a"), ("()", TEXT)],
    [("        {", MUTED)],
    [("            Console", "#d7dde8"), (".", MUTED), ("WriteLine", "#9ece6a"), ("(", TEXT), ('"Hello from C#"', "#9ece6a"), (");", TEXT)],
    [("        }", MUTED)],
    [("    }", MUTED)],
    [("}", MUTED)],
]


def font(name: str, size: int) -> ImageFont.FreeTypeFont:
    for cand in (name, "segoeui.ttf"):
        p = FONTS / cand
        if p.is_file():
            return ImageFont.truetype(str(p), size)
    return ImageFont.load_default()


def lerp(a: tuple[int, int, int], b: tuple[int, int, int], t: float) -> tuple[int, int, int]:
    return tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))


def main() -> int:
    version = sys.argv[1] if len(sys.argv) > 1 else "1.2.0"
    out = Path(sys.argv[2]) if len(sys.argv) > 2 else ASSETS / f"release_cover_{version.rsplit('.', 1)[0]}.png"
    W, H = 1600, 900

    img = Image.new("RGB", (W, H), BG)
    px = img.load()
    for y in range(H):
        t = y / H
        c = lerp((13, 16, 23), (17, 23, 36), t)
        for x in range(W):
            px[x, y] = c

    # blueprint grid
    grid = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    gd = ImageDraw.Draw(grid)
    for x in range(0, W, 40):
        gd.line([(x, 0), (x, H)], fill=(40, 56, 84, 42), width=1)
    for y in range(0, H, 40):
        gd.line([(0, y), (W, y)], fill=(40, 56, 84, 42), width=1)
    img = Image.alpha_composite(img.convert("RGBA"), grid)

    # soft blue glow behind the code card
    glow = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    ImageDraw.Draw(glow).ellipse((880, 40, 1690, 820), fill=(60, 110, 220, 85))
    glow = glow.filter(ImageFilter.GaussianBlur(130))
    img = Image.alpha_composite(img, glow)

    draw = ImageDraw.Draw(img)

    # app icon
    icon = Image.open(ASSETS / "app.ico").convert("RGBA")
    icon_small = icon.resize((68, 68), Image.LANCZOS)
    img.alpha_composite(icon_small, (104, 82))

    f_brand = font("segoeuisb.ttf", 30) if (FONTS / "segoeuisb.ttf").is_file() else font("segoeuib.ttf", 30)
    draw = ImageDraw.Draw(img)
    draw.text((190, 98), "Decompil", font=f_brand, fill=(238, 242, 250))
    draw.text((190, 132), "декомпилятор одним окном", font=font("segoeui.ttf", 15), fill=MUTED)

    # version pill (top right)
    f_ver = font("segoeuib.ttf", 17)
    vtxt = f"v{version}"
    vb = draw.textbbox((0, 0), vtxt, font=f_ver)
    vw = vb[2] - vb[0] + 34
    vx, vy = W - 104 - vw, 94
    draw.rounded_rectangle((vx, vy, vx + vw, vy + 38), radius=19, fill=(20, 30, 49), outline=(46, 66, 105), width=1)
    draw.text((vx + 17, vy + 8), vtxt, font=f_ver, fill=(143, 179, 247))

    # headline
    f_title = font("segoeuib.ttf", 112)
    title = "DECOMPIL"
    draw.text((100, 235), title, font=f_title, fill=(238, 242, 250))
    draw.rounded_rectangle((104, 380, 184, 388), radius=4, fill=ACCENT)

    draw.text((104, 416), "Минималистичный декомпилятор", font=font("segoeuib.ttf", 34), fill=TEXT)
    draw.text((104, 468), "C# / .NET  ·  Python / PyInstaller  ·  .pyc  ·  нативные PE", font=font("segoeui.ttf", 22), fill=MUTED)

    # feature chips
    chips = ["C# / .NET", "PyInstaller", ".pyc", "PE + asm", "ZIP"]
    f_chip = font("segoeuib.ttf", 18)
    cx = 104
    for chip in chips:
        bb = draw.textbbox((0, 0), chip, font=f_chip)
        cw = bb[2] - bb[0] + 34
        draw.rounded_rectangle((cx, 536, cx + cw, 582), radius=12, fill=(18, 26, 40), outline=(39, 51, 75), width=1)
        draw.text((cx + 17, 548), chip, font=f_chip, fill=(170, 190, 222))
        cx += cw + 12

    # footer
    draw.line([(104, 764), (700, 764)], fill=(32, 43, 64), width=1)
    draw.text((104, 786), "Windows x64  ·  автономный exe  ·  .NET Runtime 8 внутри", font=font("segoeui.ttf", 21), fill=MUTED)
    draw.text((104, 822), "github.com/14goga1000-create/Decompil", font=font("segoeuib.ttf", 18), fill=(122, 162, 247))

    # code card
    card = (900, 150, 1504, 734)
    shadow = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    ImageDraw.Draw(shadow).rounded_rectangle((card[0] + 8, card[1] + 24, card[2] + 8, card[3] + 24), radius=22, fill=(0, 0, 0, 140))
    shadow = shadow.filter(ImageFilter.GaussianBlur(26))
    img = Image.alpha_composite(img, shadow)
    draw = ImageDraw.Draw(img)
    draw.rounded_rectangle(card, radius=20, fill=PANEL, outline=BORDER, width=2)

    # card header
    draw.rounded_rectangle((card[0] + 22, card[1] + 20, card[0] + 34, card[1] + 32), radius=6, fill=(224, 108, 117))
    draw.rounded_rectangle((card[0] + 46, card[1] + 20, card[0] + 58, card[1] + 32), radius=6, fill=(224, 175, 104))
    draw.rounded_rectangle((card[0] + 70, card[1] + 20, card[0] + 82, card[1] + 32), radius=6, fill=(158, 206, 106))
    draw.text((card[0] + 102, card[1] + 17), "source/Program.cs", font=font("segoeuib.ttf", 17), fill=(160, 174, 198))
    draw.line([(card[0] + 2, card[1] + 54), (card[2] - 2, card[1] + 54)], fill=(24, 32, 47), width=1)

    f_code = font("consola.ttf", 21)
    f_num = font("consola.ttf", 18)
    y = card[1] + 82
    for i, segs in enumerate(CODE, start=1):
        draw.text((card[0] + 24, y + 5), f"{i:>2}", font=f_num, fill=(62, 74, 98))
        x = card[0] + 76
        for text, color in segs:
            draw.text((x, y), text, font=f_code, fill=color)
            x += draw.textlength(text, font=f_code)
        y += 40

    # search bar mock under the code
    bar = (card[0] + 24, card[3] - 62, card[2] - 24, card[3] - 22)
    draw.rounded_rectangle(bar, radius=9, fill=(18, 26, 40), outline=(39, 51, 75), width=1)
    draw.text((bar[0] + 14, bar[1] + 6), "WriteLine", font=font("consola.ttf", 18), fill=(230, 235, 245))
    draw.text((bar[2] - 112, bar[1] + 8), "2 из 2", font=font("segoeui.ttf", 16), fill=MUTED)

    # tiny dot decorations
    for i, c in enumerate([(91, 141, 239), (158, 206, 106), (224, 175, 104)]):
        r = 5
        dx, dy = 1220 + i * 26, 772
        draw.ellipse((dx - r, dy - r, dx + r, dy + r), fill=c)

    out.parent.mkdir(parents=True, exist_ok=True)
    img.convert("RGB").save(out, "PNG", optimize=True)
    print(f"saved {out} {out.stat().st_size} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
