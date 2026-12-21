"""Generates the Tor Control application and tray icons.

Requires Pillow. Run from the repository root or from this folder:

    python assets/make_icon.py
"""

from __future__ import annotations

import math
import struct
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter

HERE = Path(__file__).resolve().parent
S = 1024  # master size before downsampling
SS = 2    # extra supersampling factor


def lerp(a: float, b: float, t: float) -> float:
    return a + (b - a) * t


def blend(c1, c2, t):
    return tuple(int(round(lerp(c1[i], c2[i], t))) for i in range(len(c1)))


def rounded_rect_mask(size: int, box: tuple[int, int, int, int], radius: int) -> Image.Image:
    mask = Image.new("L", (size, size), 0)
    d = ImageDraw.Draw(mask)
    d.rounded_rectangle(box, radius=radius, fill=255)
    return mask


def vertical_gradient(size: int, top, bottom, box) -> Image.Image:
    grad = Image.new("RGB", (1, size), top)
    px = grad.load()
    y0, y1 = box
    for y in range(size):
        t = min(1.0, max(0.0, (y - y0) / max(1, (y1 - y0))))
        px[0, y] = tuple(int(round(lerp(top[i], bottom[i], t))) for i in range(3))
    return grad.resize((size, size))


def bezier(p0, p1, p2, p3, steps=60):
    pts = []
    for i in range(steps + 1):
        t = i / steps
        mt = 1 - t
        x = mt ** 3 * p0[0] + 3 * mt * mt * t * p1[0] + 3 * mt * t * t * p2[0] + t ** 3 * p3[0]
        y = mt ** 3 * p0[1] + 3 * mt * mt * t * p1[1] + 3 * mt * t * t * p2[1] + t ** 3 * p3[1]
        pts.append((x, y))
    return pts


def shield_polygon(cx: float, top: float, half_w: float, bottom: float) -> list[tuple[float, float]]:
    # Clockwise from the top center: top-left shoulder, left side, bottom tip, right side.
    right_shoulder = (cx + half_w, top + half_w * 0.30)
    left_shoulder = (cx - half_w, top + half_w * 0.30)
    tip = (cx, bottom)

    def side(sign: float):
        sx = cx + sign * half_w
        return (
            bezier((cx + sign * half_w * 0.42, top), (cx + sign * half_w * 0.90, top + half_w * 0.16), right_shoulder if sign > 0 else left_shoulder, right_shoulder if sign > 0 else left_shoulder, 24)
            if False else None
        )

    pts: list[tuple[float, float]] = [(cx, top)]
    # Right shoulder curve.
    pts += bezier(
        (cx, top),
        (cx + half_w * 0.45, top),
        (cx + half_w * 0.92, top + half_w * 0.12),
        (cx + half_w, top + half_w * 0.32),
        36,
    )
    # Right side curving into the bottom tip.
    pts += bezier(
        (cx + half_w, top + half_w * 0.32),
        (cx + half_w, top + half_w * 0.95),
        (cx + half_w * 0.58, bottom - half_w * 0.30),
        tip,
        48,
    )[1:]
    # Left side mirror (tip back to left shoulder).
    left_side = bezier(
        (cx - half_w, top + half_w * 0.32),
        (cx - half_w, top + half_w * 0.95),
        (cx - half_w * 0.58, bottom - half_w * 0.30),
        tip,
        48,
    )
    pts += left_side[-2:0:-1]
    pts += bezier(
        (cx - half_w, top + half_w * 0.32),
        (cx - half_w * 0.92, top + half_w * 0.12),
        (cx - half_w * 0.45, top),
        (cx, top),
        36,
    )[1:]
    return pts


def draw_master() -> Image.Image:
    size = S * SS
    k = size / 1024.0

    def sc(v):
        return int(round(v * k))

    # Canvas with rounded-square tile and transparent corners.
    tile_box = (sc(24), sc(24), sc(1000), sc(1000))
    tile_radius = sc(220)
    mask = rounded_rect_mask(size, tile_box, tile_radius)
    bg_top = (15, 23, 36)
    bg_bottom = (20, 38, 54)
    tile = vertical_gradient(size, bg_top, bg_bottom, (tile_box[1], tile_box[3])).convert("RGBA")

    # Subtle radial highlight near the upper center.
    glow = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    gd = ImageDraw.Draw(glow)
    gd.ellipse((sc(180), sc(60), sc(850), sc(760)), fill=(62, 230, 168, 26))
    glow = glow.filter(ImageFilter.GaussianBlur(sc(110)))
    tile = Image.alpha_composite(tile, glow)

    # Inner border.
    border = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    bd = ImageDraw.Draw(border)
    bd.rounded_rectangle((sc(36), sc(36), sc(988), sc(988)), radius=sc(208), outline=(70, 105, 130, 150), width=sc(10))
    tile = Image.alpha_composite(tile, border)

    # Signal arcs in the upper-right corner (behind the shield).
    arcs = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    ad = ImageDraw.Draw(arcs)
    cx_arc, cy_arc = sc(792), sc(250)
    for idx, radius in enumerate((sc(70), sc(120), sc(170))):
        bbox = (cx_arc - radius, cy_arc - radius, cx_arc + radius, cy_arc + radius)
        ad.arc(bbox, start=-95, end=15, fill=(180, 245, 220, 170 - idx * 30), width=sc(18))
    # Amber signal dot.
    dr = sc(29)
    ad.ellipse((cx_arc - dr, cy_arc - dr, cx_arc + dr, cy_arc + dr), fill=(255, 200, 87, 255))
    arcs = arcs.filter(ImageFilter.GaussianBlur(sc(1.2)))
    tile = Image.alpha_composite(tile, arcs)

    # Shield glow.
    shield_pts = shield_polygon(S / 2 * k, 190 * k, 300 * k, 872 * k)
    glow_layer = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    gdraw = ImageDraw.Draw(glow_layer)
    gdraw.polygon(shield_pts, fill=(46, 214, 160, 150))
    glow_layer = glow_layer.filter(ImageFilter.GaussianBlur(sc(36)))
    tile = Image.alpha_composite(tile, glow_layer)

    # Shield body with vertical mint gradient.
    shield_top = (86, 240, 186)
    shield_bottom = (24, 170, 128)
    grad = vertical_gradient(size, shield_top, shield_bottom, (sc(190), sc(870))).convert("RGBA")
    shield_mask = Image.new("L", (size, size), 0)
    ImageDraw.Draw(shield_mask).polygon(shield_pts, fill=255)
    shield_fill = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    shield_fill.paste(grad, (0, 0), shield_mask)
    tile = Image.alpha_composite(tile, shield_fill)

    # Dark tunnel opening inside the shield (arch with straight sides down to the lower shield).
    tunnel = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    td = ImageDraw.Draw(tunnel)
    arch_cx, arch_cy = sc(512), sc(590)
    arch_r = sc(150)
    td.ellipse((arch_cx - arch_r, arch_cy - arch_r, arch_cx + arch_r, arch_cy + arch_r), fill=(14, 29, 42, 255))
    td.rectangle((arch_cx - arch_r, arch_cy, arch_cx + arch_r, sc(790)), fill=(14, 29, 42, 255))
    # Clip the tunnel to the shield silhouette by multiplying masks.
    tunnel_alpha = tunnel.getchannel("A")
    clipped = Image.new("L", (size, size), 0)
    clipped.paste(tunnel_alpha, (0, 0), shield_mask)
    tunnel.putalpha(clipped)
    tile = Image.alpha_composite(tile, tunnel)

    # Bright arrow passing through the tunnel from left to right.
    arrow = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    ard = ImageDraw.Draw(arrow)
    shaft_y = sc(610)
    shaft_h = sc(40)
    ard.rounded_rectangle((sc(340), shaft_y - shaft_h // 2, sc(650), shaft_y + shaft_h // 2), radius=sc(20), fill=(244, 250, 252, 255))
    head = [(sc(632), sc(530)), (sc(760), shaft_y), (sc(632), sc(690))]
    ard.polygon(head, fill=(244, 250, 252, 255))
    # Soft arrow glow.
    arrow_glow = arrow.filter(ImageFilter.GaussianBlur(sc(14)))
    tile = Image.alpha_composite(tile, arrow_glow)
    tile = Image.alpha_composite(tile, arrow)

    # Subtle inner shadow at the bottom of the tunnel and top highlight on the tile.
    overlay = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    od = ImageDraw.Draw(overlay)
    od.ellipse((sc(100), sc(18), sc(924), sc(260)), fill=(255, 255, 255, 12))
    overlay = overlay.filter(ImageFilter.GaussianBlur(sc(70)))
    tile = Image.alpha_composite(tile, overlay)

    # Apply outer rounded tile alpha mask.
    tile.putalpha(mask)
    master = tile.resize((S, S), Image.LANCZOS)
    return master


def make_tray_icon(master: Image.Image, color: tuple[int, int, int, int]) -> Image.Image:
    icon = master.resize((32, 32), Image.LANCZOS).convert("RGBA")
    # Status dot bottom-right with a dark ring for contrast against any taskbar.
    d = ImageDraw.Draw(icon)
    cx, cy, r = 24, 23, 7
    d.ellipse((cx - r - 1.6, cy - r - 1.6, cx + r + 1.6, cy + r + 1.6), fill=(13, 20, 30, 255))
    d.ellipse((cx - r, cy - r, cx + r, cy + r), fill=color)
    # Tiny highlight.
    d.ellipse((cx - 3, cy - 4, cx - 0.5, cy - 1.5), fill=(255, 255, 255, 120))
    return icon


def write_single_ico_bmp(path: Path, img: Image.Image) -> None:
    """Writes a single-image 32bpp ICO with classic DIB payload (CreateIconFromResourceEx safe)."""
    img = img.convert("RGBA")
    w, h = img.size
    pixels = img.load()
    # DIB rows are bottom-up BGRA.
    xor_rows = bytearray()
    for y in range(h - 1, -1, -1):
        for x in range(w):
            r, g, b, a = pixels[x, y]
            xor_rows += bytes((b, g, r, a))
    # AND mask: 1 bit per pixel, rows padded to 4 bytes, bottom-up (1 = transparent).
    row_bytes = ((w + 31) // 32) * 4
    and_mask = bytearray(row_bytes * h)
    for row in range(h):
        y = h - 1 - row
        base = row * row_bytes
        for x in range(w):
            r, g, b, a = pixels[x, y]
            if a < 128:
                and_mask[base + x // 8] |= 1 << (7 - (x % 8))
    bih = struct.pack(
        "<IiiHHIIiiII",
        40,          # biSize
        w,           # biWidth
        h * 2,       # biHeight (XOR + AND)
        1,           # biPlanes
        32,          # biBitCount
        0,           # biCompression (BI_RGB)
        len(xor_rows) + len(and_mask),
        0, 0, 0, 0,
    )
    payload = bih + bytes(xor_rows) + bytes(and_mask)
    header = struct.pack("<HHH", 0, 1, 1)
    entry = struct.pack("<BBBBHHII", w if w < 256 else 0, h if h < 256 else 0, 0, 0, 1, 32, len(payload), 6 + 16)
    path.write_bytes(header + entry + payload)


def main() -> None:
    master = draw_master()
    master.save(HERE / "icon-256.png", sizes=[(256, 256)])
    master.resize((256, 256), Image.LANCZOS).save(HERE / "icon-256.png")
    master.resize((512, 512), Image.LANCZOS).save(HERE / "icon-512.png")

    # Multi-resolution application icon for the executable resource and window.
    ico_sizes = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
    master.save(HERE / "app.ico", format="ICO", sizes=ico_sizes)

    # Raw RGBA for the egui viewport icon (no runtime image decoder needed).
    icon64 = master.resize((64, 64), Image.LANCZOS)
    (HERE / "icon_64.rgba").write_bytes(icon64.tobytes())

    # Status tray icons (green = tunnel on, red = off).
    green = make_tray_icon(master, (62, 230, 168, 255))
    red = make_tray_icon(master, (255, 92, 122, 255))
    write_single_ico_bmp(HERE / "tray_green.ico", green)
    write_single_ico_bmp(HERE / "tray_red.ico", red)
    green.resize((128, 128), Image.NEAREST).save(HERE / "tray_green_preview.png")
    red.resize((128, 128), Image.NEAREST).save(HERE / "tray_red_preview.png")
    print("icons written to", HERE)


if __name__ == "__main__":
    main()
