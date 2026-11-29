"""Writes the app's icons from the EagleEye emblem (agent-gui/eagleeye/gui/assets/mark.png, the same
mark as the dashboard and the computers' agent): the launcher icon's foreground at each screen density
(an adaptive icon, 108 dp with the mark inside the 66 dp safe zone that every launcher's mask keeps)
and the mark itself for the app's header. Needs Pillow. Run from mobile-agent: python tools/make_icons.py
"""

from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
MARK = ROOT.parent / "agent-gui" / "eagleeye" / "gui" / "assets" / "mark.png"
RES = ROOT / "app" / "src" / "main" / "res"
DENSITIES = {"mdpi": 1, "hdpi": 1.5, "xhdpi": 2, "xxhdpi": 3, "xxxhdpi": 4}
CANVAS_DP = 108
MARK_DP = 48          # the mark's height: its whole box (wing tips at the corners) fits the round 66 dp safe zone

mark = Image.open(MARK).convert("RGBA")
mark = mark.crop(mark.getbbox())

for name, scale in DENSITIES.items():
    side = round(CANVAS_DP * scale)
    height = round(MARK_DP * scale)
    width = round(mark.width * height / mark.height)
    canvas = Image.new("RGBA", (side, side), (0, 0, 0, 0))
    canvas.alpha_composite(mark.resize((width, height), Image.LANCZOS), ((side - width) // 2, (side - height) // 2))
    out = RES / f"mipmap-{name}" / "ic_launcher_foreground.png"
    out.parent.mkdir(parents=True, exist_ok=True)
    canvas.save(out, optimize=True)
    print(out.relative_to(ROOT), canvas.size)

header = RES / "drawable-nodpi" / "eagleeye_mark.png"
header.parent.mkdir(parents=True, exist_ok=True)
mark.save(header, optimize=True)
print(header.relative_to(ROOT), mark.size)
