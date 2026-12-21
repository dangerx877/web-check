"""Generate the application icon (webcheck_pro.png / .ico / .icns-ready PNG) with Pillow.

    python deploy/pyinstaller/make_icon.py [outdir]

A shield with a magnifying-glass check mark, drawn procedurally (no third-party artwork).
Pillow is installed with qrcode[pil] (a runtime dependency).
"""

from __future__ import annotations

import sys
from pathlib import Path

SIZES = [16, 24, 32, 48, 64, 128, 256]


def draw(size: int = 1024):
    from PIL import Image, ImageDraw
    s = size
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    # shield
    top, bottom, left, right = s * 0.06, s * 0.96, s * 0.12, s * 0.88
    mid = s / 2
    shield = [(mid, top), (right, top + s * 0.12), (right, s * 0.50),
              (mid, bottom), (left, s * 0.50), (left, top + s * 0.12)]
    d.polygon(shield, fill=(23, 92, 211, 255))
    inner = [(mid, top + s * 0.06), (right - s * 0.05, top + s * 0.16), (right - s * 0.05, s * 0.50),
             (mid, bottom - s * 0.08), (left + s * 0.05, s * 0.50), (left + s * 0.05, top + s * 0.16)]
    d.polygon(inner, fill=(37, 129, 247, 255))
    # magnifying glass
    cx, cy, r = s * 0.46, s * 0.44, s * 0.19
    w = max(2, int(s * 0.055))
    d.ellipse([cx - r, cy - r, cx + r, cy + r], outline=(255, 255, 255, 255), width=w)
    hx, hy = cx + r * 0.72, cy + r * 0.72
    d.line([(hx, hy), (hx + s * 0.16, hy + s * 0.16)], fill=(255, 255, 255, 255), width=int(w * 1.5))
    # check mark inside the lens
    d.line([(cx - r * 0.5, cy + r * 0.02), (cx - r * 0.12, cy + r * 0.42), (cx + r * 0.55, cy - r * 0.38)],
           fill=(255, 255, 255, 255), width=w, joint="curve")
    return img


def main(outdir: str | None = None) -> Path:
    out = Path(outdir) if outdir else Path(__file__).resolve().parent
    out.mkdir(parents=True, exist_ok=True)
    img = draw(1024)
    png = out / "webcheck_pro.png"
    img.resize((512, 512)).save(png, optimize=True)
    ico = out / "webcheck_pro.ico"
    img.resize((256, 256)).save(ico, format="ICO", sizes=[(n, n) for n in SIZES])
    return ico


if __name__ == "__main__":
    print(main(sys.argv[1] if len(sys.argv) > 1 else None))
