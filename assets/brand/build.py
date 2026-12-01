"""Build the Orchard brand assets.

Run from anywhere:  python assets/brand/build.py
Needs ImageMagick 7 (`magick`, with the RSVG delegate) on PATH.
Writes SVG sources, PNG renders, ICO files and the contact sheet next to this file.
"""
import math
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
SRC = HERE / "src"          # pixel-tuned SVG sources per size
PNG = HERE / "png"          # rendered PNGs
TRAY = HERE / "tray"

# Palette (see BRAND.md). OKLCH originals in comments.
SPROUT = "#76BB40"   # oklch(0.72 0.17 134)  light half of the leaf
GROVE = "#006A47"    # oklch(0.46 0.105 163) deep half of the leaf, primary brand colour
CANOPY = "#75D079"   # oklch(0.78 0.15 145)  accent on dark surfaces
BARK = "#161C19"     # oklch(0.22 0.012 160) ink
MIST = "#F2F6F1"     # oklch(0.97 0.008 140) paper
NIGHT = "#063725"    # oklch(0.30 0.06 163)  deep background (hero)

ICON_SIZES = [16, 20, 24, 32, 40, 48, 64, 256]
TRAY_SIZES = [16, 20, 24, 32]

# Per-size leaf box (padding, corner radius), tuned so the straight edges sit on whole pixels.
LEAF_FIT = {16: (1, 10), 20: (1, 13), 24: (1, 15), 32: (2, 20), 40: (2, 25),
            48: (3, 29), 64: (4, 39), 256: (16, 157)}


def leaf_path(x0, y0, x1, y1, r):
    """A square with the top-left and bottom-right corners rounded: the tile leaf.

    Sharp corners: top-right (leaf tip) and bottom-left (stem)."""
    return (f"M{x0 + r:g},{y0:g} H{x1:g} V{y1 - r:g} A{r:g},{r:g} 0 0 1 {x1 - r:g},{y1:g} "
            f"H{x0:g} V{y0 + r:g} A{r:g},{r:g} 0 0 1 {x0 + r:g},{y0:g} Z")


def leaf_group(x0, y0, x1, y1, r, uid, light=SPROUT, deep=GROVE, gradient=False):
    """Two-tone leaf: light upper-left half, deep lower-right half, split on the midrib."""
    d = leaf_path(x0, y0, x1, y1, r)
    defs = (f"<clipPath id='{uid}u'><polygon points='{x0:g},{y0:g} {x1:g},{y0:g} {x0:g},{y1:g}'/></clipPath>"
            f"<clipPath id='{uid}d'><polygon points='{x1:g},{y0:g} {x1:g},{y1:g} {x0:g},{y1:g}'/></clipPath>")
    fl, fd = light, deep
    if gradient:
        defs += (f"<linearGradient id='{uid}gl' x1='0' y1='0' x2='0' y2='1'><stop offset='0' stop-color='#86C94F'/>"
                 f"<stop offset='1' stop-color='{light}'/></linearGradient>"
                 f"<linearGradient id='{uid}gd' x1='0' y1='0' x2='0' y2='1'><stop offset='0' stop-color='#007A52'/>"
                 f"<stop offset='1' stop-color='#005A3C'/></linearGradient>")
        fl, fd = f"url(#{uid}gl)", f"url(#{uid}gd)"
    body = (f"<path d='{d}' fill='{fl}' clip-path='url(#{uid}u)'/>"
            f"<path d='{d}' fill='{fd}' clip-path='url(#{uid}d)'/>")
    return defs, body


def mono_leaf(x0, y0, x1, y1, r, uid, color, vein=None, cls=None):
    """Single-colour silhouette. `vein` = (width, reach 0..1) cuts the midrib from the stem."""
    d = leaf_path(x0, y0, x1, y1, r)
    paint = f"class='{cls}'" if cls else f"fill='{color}'"
    if not vein:
        return "", f"<path d='{d}' {paint}/>"
    w, reach = vein
    ex, ey = x0 + (x1 - x0) * reach, y1 - (y1 - y0) * reach
    defs = (f"<mask id='{uid}m' maskUnits='userSpaceOnUse' x='-10' y='-10' width='1000' height='1000'>"
            f"<rect x='-10' y='-10' width='1000' height='1000' fill='white'/>"
            f"<line x1='{x0 - 4:g}' y1='{y1 + 4:g}' x2='{ex:g}' y2='{ey:g}' stroke='black' stroke-width='{w:g}' "
            f"stroke-linecap='round'/></mask>")
    return defs, f"<path d='{d}' {paint} mask='url(#{uid}m)'/>"


def svg(w, h, defs, body):
    return (f"<svg xmlns='http://www.w3.org/2000/svg' width='{w}' height='{h}' viewBox='0 0 {w} {h}'>"
            f"<defs>{defs}</defs>{body}</svg>\n")


# ---------------------------------------------------------------- wordmark
# Monoline geometric lowercase built from one circle and one stem width.
XH = 28.0          # x-height
ASC = 40.0         # ascender height (h, d)
SW = 5.4           # stroke width
RC = (XH - SW) / 2 + 0.35   # bowl centreline radius (+ a little overshoot)
BASE = 40.0        # baseline y
CY = BASE - XH / 2  # bowl centre y
GAP = 3.4          # space between letters


def wordmark_paths():
    """Return (list of path d strings, total advance width)."""
    paths = []

    def bowl(cx):
        return (f"M{cx - RC:.2f},{CY:.2f} a{RC:.2f},{RC:.2f} 0 1 0 {2 * RC:.2f},0 "
                f"a{RC:.2f},{RC:.2f} 0 1 0 {-2 * RC:.2f},0")

    def stem(sx, top):
        return f"M{sx:.2f},{BASE:.2f} V{top:.2f}"

    def r_letter(sx):
        # Stem plus a shoulder that ends on the 45 degree diagonal, pointing up-right like the leaf tip.
        paths.append(stem(sx, BASE - XH))
        rr = RC
        ccx, ccy = sx + rr, CY
        a1 = math.radians(-45)
        p1 = (ccx + rr * math.cos(a1), ccy + rr * math.sin(a1))
        paths.append(f"M{sx:.2f},{ccy:.2f} A{rr:.2f},{rr:.2f} 0 0 1 {p1[0]:.2f},{p1[1]:.2f}")
        # the cut is perpendicular to the stroke, so its far corner reaches this x:
        return p1[0] + (SW / 2) * math.cos(math.radians(45))

    x = SW / 2 + 0.5
    # o
    cx = x + RC
    paths.append(bowl(cx))
    x = cx + RC + SW / 2 + GAP + SW / 2
    # r
    x = r_letter(x) + GAP + 0.6
    # c: open bowl, terminals cut on the 45 degree diagonals
    cx = x + RC
    t = math.radians(45)
    pu = (cx + RC * math.cos(t), CY - RC * math.sin(t))
    pl = (cx + RC * math.cos(t), CY + RC * math.sin(t))
    paths.append(f"M{pu[0]:.2f},{pu[1]:.2f} A{RC:.2f},{RC:.2f} 0 1 0 {pl[0]:.2f},{pl[1]:.2f}")
    x = pu[0] + (SW / 2) * math.cos(t) + GAP + 1.2 + SW / 2
    # h
    sx = x
    paths.append(stem(sx, BASE - ASC))
    paths.append(f"M{sx:.2f},{BASE:.2f} V{CY:.2f} a{RC:.2f},{RC:.2f} 0 0 1 {2 * RC:.2f},0 V{BASE:.2f}")
    x = sx + 2 * RC + SW / 2 + GAP + SW / 2
    # a: bowl + right stem
    cx = x + RC
    paths.append(bowl(cx))
    paths.append(stem(cx + RC, BASE - XH))
    x = cx + RC + SW / 2 + GAP + SW / 2
    # r
    x = r_letter(x) + GAP + 0.6
    # d: bowl + tall right stem
    cx = x + RC
    paths.append(bowl(cx))
    paths.append(stem(cx + RC, BASE - ASC))
    width = cx + RC + SW / 2 + 0.5
    return paths, width


def wordmark_group(paint, dx=0.0, dy=0.0, scale=1.0):
    paths, width = wordmark_paths()
    ds = "".join(f"<path d='{d}'/>" for d in paths)
    return (f"<g transform='translate({dx:g} {dy:g}) scale({scale:g})' {paint} fill='none' "
            f"stroke-width='{SW}' stroke-linecap='butt' stroke-linejoin='round'>{ds}</g>"), width


# Adaptive ink for SVGs shown with <img>: follows the viewer's light/dark preference.
ADAPT = ("<style>.ink{stroke:%s}.inkf{fill:%s}"
         "@media (prefers-color-scheme: dark){.ink{stroke:%s}.inkf{fill:%s}}</style>" % (BARK, BARK, MIST, MIST))


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def magick(*args):
    subprocess.run(["magick", *map(str, args)], check=True)


def build_svgs():
    # Master mark, 48 grid.
    d, b = leaf_group(3, 3, 45, 45, 29, "m")
    write(HERE / "mark.svg", svg(48, 48, d, b))
    # Single-colour mark: the midrib is cut so the leaf still reads without the two tones.
    d, b = mono_leaf(3, 3, 45, 45, 29, "s", BARK, vein=(3.2, 0.62), cls="inkf")
    write(HERE / "mark-mono.svg", svg(48, 48, ADAPT + d, b))

    _, ww = wordmark_paths()
    W, H = math.ceil(ww), 41
    for name, color in (("wordmark.svg", None), ("wordmark-on-light.svg", BARK), ("wordmark-on-dark.svg", MIST)):
        paint = "class='ink'" if color is None else f"stroke='{color}'"
        g, _ = wordmark_group(paint)
        write(HERE / name, svg(W, H, ADAPT if color is None else "", g))

    # Horizontal lockup. Wordmark ascender = 40, mark = 48 box with 42 leaf; baselines share the leaf bottom.
    gap = 16
    for name, color in (("lockup.svg", None), ("lockup-on-light.svg", BARK), ("lockup-on-dark.svg", MIST)):
        d, b = leaf_group(3, 3, 45, 45, 29, "l")
        paint = "class='ink'" if color is None else f"stroke='{color}'"
        g, _ = wordmark_group(paint, dx=48 + gap, dy=5)
        total_w = math.ceil(48 + gap + ww)
        write(HERE / name, svg(total_w, 48, (ADAPT if color is None else "") + d, b + g))

    # Pixel-tuned app icon sources.
    for n in ICON_SIZES:
        p, r = LEAF_FIT[n]
        d, b = leaf_group(p, p, n - p, n - p, r, f"a{n}", gradient=n >= 48)
        write(SRC / f"app-{n}.svg", svg(n, n, d, b))

    # Tray glyphs: single-colour silhouette. Vein only where there are enough pixels for it.
    for theme, color in (("light-taskbar", "#1B1F1D"), ("dark-taskbar", "#F4F7F4")):
        for n in TRAY_SIZES:
            p, r = LEAF_FIT[n]
            vein = None if n < 24 else (max(1.6, n / 11), 0.58)
            d, b = mono_leaf(p, p, n - p, n - p, r, f"t{n}", color, vein)
            write(SRC / f"tray-{theme}-{n}.svg", svg(n, n, d, b))

    # Drive icon: a light slab, like Explorer's drive glyphs, with the leaf on its face.
    for n in ICON_SIZES:
        write(SRC / f"drive-{n}.svg", drive_svg(n))


def drive_svg(n):
    """Slab drive with the leaf. Geometry snapped per size."""
    k = n / 256
    if n <= 24:
        top = {16: 3, 20: 4, 24: 5}[n]
        bot = n - top + 1
        x0, x1 = 0.5, n - 0.5
        rx = {16: 2, 20: 2.5, 24: 3}[n]
        lp = {16: 2, 20: 2, 24: 3}[n]
        lh = bot - top - 2 * lp
        lx0, ly0 = 2 + (0 if n == 16 else 1), top + lp
        stroke_w = 1
    else:
        top, bot = round(84 * k), round(204 * k)
        x0, x1 = round(16 * k) + 0.5, n - round(16 * k) - 0.5
        rx = max(3, round(20 * k))
        lp = round(18 * k)
        lh = bot - top - 2 * lp
        lx0, ly0 = round(40 * k), top + lp
        stroke_w = 1 if n < 64 else 2
    leaf = (lx0, ly0, lx0 + lh, ly0 + lh, round(lh * 0.7))
    uid = f"dr{n}"
    defs = (f"<linearGradient id='{uid}g' x1='0' y1='0' x2='0' y2='1'><stop offset='0' stop-color='#F3F6F4'/>"
            f"<stop offset='1' stop-color='#C9D1CC'/></linearGradient>")
    inset = stroke_w / 2
    slab = (f"<rect x='{x0 - 0.5 + inset:g}' y='{top + inset:g}' width='{x1 - x0 + 1 - 2 * inset:g}' "
            f"height='{bot - top - 2 * inset:g}' rx='{rx:g}' "
            f"fill='url(#{uid}g)' stroke='#66736C' stroke-width='{stroke_w:g}'/>")
    ld, lb = leaf_group(*leaf, uid + "l")
    led = ""
    if n >= 32:
        r = max(1.0, round(8 * k * 2) / 2)
        led = (f"<rect x='{x1 - round(64 * k):g}' y='{bot - round(30 * k) - r:g}' width='{round(30 * k):g}' "
               f"height='{2 * r:g}' rx='{r:g}' fill='#8C9891'/>")
    return svg(n, n, defs + ld, slab + lb + led)


def render_png(svg_path, png_path):
    png_path.parent.mkdir(parents=True, exist_ok=True)
    magick("-background", "none", svg_path, f"PNG32:{png_path}")


def build_rasters():
    for n in ICON_SIZES:
        render_png(SRC / f"app-{n}.svg", PNG / f"app-{n}.png")
        render_png(SRC / f"drive-{n}.svg", PNG / f"drive-{n}.png")
    magick(*[PNG / f"app-{n}.png" for n in ICON_SIZES], HERE / "orchard.ico")
    magick(*[PNG / f"drive-{n}.png" for n in ICON_SIZES], HERE / "orchard-drive.ico")
    for theme in ("light-taskbar", "dark-taskbar"):
        for n in TRAY_SIZES:
            render_png(SRC / f"tray-{theme}-{n}.svg", TRAY / f"tray-{theme}-{n}.png")
        magick(*[TRAY / f"tray-{theme}-{n}.png" for n in TRAY_SIZES], TRAY / f"tray-{theme}.ico")
    for size in (128, 512):
        magick("-background", "none", "-density", str(96 * size // 48 * 2), HERE / "mark.svg",
               "-resize", f"{size}x{size}", f"PNG32:{PNG / f'mark-{size}.png'}")


def contact_sheet():
    """Every icon at 1x and zoomed (nearest neighbour), on the background it is made for."""
    families = [("app icon  orchard.ico", "app", ICON_SIZES, ("light", "dark")),
                ("drive icon  orchard-drive.ico", "drive", ICON_SIZES, ("light", "dark")),
                ("tray, light taskbar", "tray-light-taskbar", TRAY_SIZES, ("light",)),
                ("tray, dark taskbar", "tray-dark-taskbar", TRAY_SIZES, ("dark",))]
    bgs = {"light": "#F3F3F3", "dark": "#202020"}
    tmp = HERE / "_sheet"
    tmp.mkdir(exist_ok=True)
    rows = []
    for label, stem, sizes, themes in families:
        for theme in themes:
            bg = bgs[theme]
            cells = []
            for n in sizes:
                f = (TRAY if stem.startswith("tray") else PNG) / f"{stem}-{n}.png"
                z = 8 if n <= 32 else (4 if n <= 64 else 1)
                cell = tmp / f"{stem}_{theme}_{n}.png"
                big = tmp / f"z_{stem}_{theme}_{n}.png"
                magick(f, "-filter", "point", "-resize", f"{z * 100}%", "-background", bg,
                       "-bordercolor", bg, "-border", "10", big)
                one = tmp / f"o_{stem}_{theme}_{n}.png"
                magick(f, "-background", bg, "-bordercolor", bg, "-border", "10", one)
                parts = [big, one] if z > 1 else [one]
                magick(*parts, "-background", bg, "-gravity", "south", "+append",
                       "-gravity", "north", "-background", bg, "-splice", "0x22",
                       "-gravity", "northwest", "-fill", "#8A8A8A", "-font", "Segoe-UI", "-pointsize", "13",
                       "-annotate", "+10+4", f"{n}px", "+repage", "-bordercolor", bg, "-border", "6", cell)
                cells.append(cell)
            row = tmp / f"row_{stem}_{theme}.png"
            magick(*cells, "-background", bg, "-gravity", "south", "+append",
                   "-gravity", "northwest", "-background", bg, "-splice", "0x30",
                   "-font", "Segoe-UI", "-pointsize", "16", "-fill", "#8A8A8A",
                   "-annotate", "+14+10", f"{label}  ({theme} background, zoomed then 1:1)", row)
            rows.append(row)
    magick(*rows, "-background", "#F3F3F3", "-gravity", "northwest", "-append", "+repage", HERE / "contact-sheet.png")
    for f in tmp.iterdir():
        f.unlink()
    tmp.rmdir()


EDGE = pathlib.Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")


def hero():
    """Render hero.html to hero.png (1280 x 640) with headless Microsoft Edge."""
    subprocess.run([str(EDGE), "--headless=new", "--disable-gpu", "--hide-scrollbars",
                    "--allow-file-access-from-files", "--force-device-scale-factor=1",
                    "--window-size=1280,640", f"--screenshot={HERE / 'hero.png'}",
                    (HERE / "hero.html").as_uri()], check=True, capture_output=True)


def sync_app_icons():
    """Copy the icons the Tauri app embeds into app/src-tauri/icons and app/ui/img."""
    app = HERE.parent.parent / "app"
    icons = app / "src-tauri" / "icons"
    if not icons.is_dir():
        return
    (icons / "tray").mkdir(exist_ok=True)
    for n in TRAY_SIZES:
        for theme in ("light-taskbar", "dark-taskbar"):
            name = f"tray-{theme}-{n}.png"
            (icons / "tray" / name).write_bytes((TRAY / name).read_bytes())
    (icons / "icon.ico").write_bytes((HERE / "orchard.ico").read_bytes())
    (icons / "32x32.png").write_bytes((PNG / "app-32.png").read_bytes())
    (icons / "icon.png").write_bytes((PNG / "app-256.png").read_bytes())
    magick("-background", "none", "-density", "384", SRC / "app-256.svg", "-resize", "128x128",
           f"PNG32:{icons / '128x128.png'}")
    img = app / "ui" / "img"
    img.mkdir(exist_ok=True)
    (img / "mark.svg").write_bytes((HERE / "mark.svg").read_bytes())
    for n in (32, 64):
        (img / f"drive-{n}.png").write_bytes((PNG / f"drive-{n}.png").read_bytes())


if __name__ == "__main__":
    if "--hero" in sys.argv:
        hero()
        sys.exit(0)
    build_svgs()
    if "--svg-only" not in sys.argv:
        build_rasters()
        contact_sheet()
        sync_app_icons()
        if EDGE.exists():
            hero()
    print("brand assets written to", HERE)
