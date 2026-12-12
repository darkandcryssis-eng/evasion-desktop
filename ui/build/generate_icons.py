"""Render the selected ev ligature from ui/assets/mark.svg.

    python -m pip install Pillow CairoSVG==2.7.1
    python ui/build/generate_icons.py

Keep the outline in mark.svg; the transparent logo, tray mask and multi-resolution ICOs
are generated from that one source. No glow or state-dependent geometry.
"""
from io import BytesIO
from pathlib import Path

import cairosvg
from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
SIZES = [16, 20, 24, 28, 32, 40, 48, 64, 128, 256]
MARK = (ROOT / "assets/mark.svg").read_text(encoding="utf-8")
LOGO = MARK.replace('width="256" height="256" viewBox="0 -45 200 200"',
                    'width="200" height="112" viewBox="0 0 200 112"')


def render(source, size):
    """Supersample each target, including every individual ICO resource."""
    data = cairosvg.svg2png(bytestring=source.encode(), output_width=size * 4, output_height=size * 4)
    return Image.open(BytesIO(data)).convert("RGBA").resize((size, size), Image.Resampling.LANCZOS)


if __name__ == "__main__":
    (ROOT / "assets/logo.svg").write_text(LOGO, encoding="utf-8")
    # Align the horizontal stroke with the 32px tray grid: (46+47.75)*32/200 = 15.
    tray = MARK.replace("0 -45 200 200", "0 -47.75 200 200")
    render(tray, 256).save(ROOT / "assets/mark.png")
    render(MARK, 512).save(ROOT / "build/appicon.png")
    images = [render(MARK, size) for size in SIZES]
    for target in (ROOT / "assets/tray.ico", ROOT / "build/windows/icon.ico"):
        images[-1].save(target, format="ICO", sizes=[(s, s) for s in SIZES], append_images=images[:-1])
