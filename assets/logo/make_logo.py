#!/usr/bin/env python3
"""PocketHunter pixel wordmark: blocky banded letters with trailing outline
echoes, plus an original pixel crosshair emblem with two glowing vents.
Everything is drawn on a unit grid, then exported as PNG and SVG."""
from PIL import Image
import math, os, sys

OUT = os.path.dirname(os.path.abspath(__file__))

GOLD_HI = "#F2C44D"
GOLD = "#D6A531"
GOLD_DK = "#A8781C"
INK = "#17171B"
IVORY = "#ECE6DA"
GLOW = "#FFE3B8"
GLOW_EDGE = "#F59E3A"
RED = "#E23B4E"

GLYPHS = {
    "P": ["#####", "#...#", "#####", "#....", "#...."],
    "O": ["#####", "#...#", "#...#", "#...#", "#####"],
    "C": ["#####", "#....", "#....", "#....", "#####"],
    "K": ["#..##", "#.##.", "###..", "#.##.", "#..##"],
    "E": ["#####", "#....", "####.", "#....", "#####"],
    "T": ["#####", "..#..", "..#..", "..#..", "..#.."],
    "H": ["#...#", "#...#", "#####", "#...#", "#...#"],
    "U": ["#...#", "#...#", "#...#", "#...#", "#####"],
    "N": ["##..#", "###.#", "#.###", "#..##", "#...#"],
    "R": ["#####", "#...#", "#####", "#.##.", "#..##"],
}
CELL = 6          # units per glyph cell
LETTER_GAP = 1.5  # cells between letters
ECHOES = [(5, 5), (3, 3)]   # outline echo offsets (far first), in units


def word_cells(word, ox, oy):
    """Return {(x,y): band} for the letters of word at unit offset."""
    px = {}
    x0 = ox
    for ch in word:
        g = GLYPHS[ch]
        for r, row in enumerate(g):
            for c, v in enumerate(row):
                if v != "#":
                    continue
                for dy in range(CELL):
                    for dx in range(CELL):
                        px[(x0 + c * CELL + dx, oy + r * CELL + dy)] = r  # band = glyph row
        x0 += int((5 + LETTER_GAP) * CELL)
    return px


def word_width(word):
    return len(word) * 5 * CELL + int((len(word) - 1) * LETTER_GAP * CELL)


def band_color(row, palette):
    return palette[row]


def wordmark_layers(cells, palette):
    """Echo outlines behind, letters on top. Returns {(x,y): color}."""
    img = {}
    mask = set(cells)
    for ex, ey in ECHOES:
        shifted = {(x + ex, y + ey): b for (x, y), b in cells.items()}
        s = set(shifted)
        for (x, y), b in shifted.items():
            edge = any((x + a, y + c) not in s for a, c in ((1, 0), (-1, 0), (0, 1), (0, -1)))
            if edge and (x, y) not in mask:
                img[(x, y)] = band_color(b, palette)
    for p, b in cells.items():
        img[p] = band_color(b, palette)
    return img


def emblem(N, ox, oy, inner, ring_col):
    """Original pixel emblem: octagon crosshair ring, dark core, two glowing
    slanted vents, red slash behind."""
    img = {}
    c = (N - 1) / 2
    r_out, r_in = N * 0.36, N * 0.27

    def oct_d(dx, dy):
        return max(abs(dx), abs(dy), (abs(dx) + abs(dy)) * 0.72)

    for y in range(N):
        for x in range(N):
            dx, dy = x - c, y - c
            d = oct_d(dx, dy)
            # red slash behind (top-right to bottom-left), stepped like pixel art
            if d > r_out and d < N * 0.5 and abs(dx + dy + ((x // 3) % 2)) <= N * 0.07:
                img[(ox + x, oy + y)] = RED
            if d <= r_out:
                if d >= r_in:
                    gap = (abs(dx) <= N * 0.035 or abs(dy) <= N * 0.035)
                    if not gap:
                        # top-left lit, bottom-right shaded
                        img[(ox + x, oy + y)] = GOLD_HI if dx + dy < -N * 0.1 else (GOLD if dx + dy < N * 0.12 else GOLD_DK)
                else:
                    img[(ox + x, oy + y)] = inner
                    # crosshair ticks pointing in
                    if (abs(dx) <= N * 0.035 and abs(dy) > r_in - N * 0.1) or (abs(dy) <= N * 0.035 and abs(dx) > r_in - N * 0.1):
                        img[(ox + x, oy + y)] = ring_col
    # two glowing slanted vents (parallelograms)
    vent = set()
    h = N * 0.15
    for y in range(N):
        for x in range(N):
            dx, dy = x - c, y - c
            if abs(dy) > h:
                continue
            u = dx + 0.55 * dy
            if -N * 0.13 <= u <= -N * 0.03 or N * 0.02 <= u <= N * 0.12:
                vent.add((x, y))
    for (x, y) in vent:
        edge = any((x + a, y + b) not in vent for a, b in ((1, 0), (-1, 0), (0, 1), (0, -1)))
        img[(ox + x, oy + y)] = GLOW_EDGE if edge else GLOW
    return img


def render(img, W, H, scale, bg, path):
    im = Image.new("RGBA", (W * scale, H * scale), bg)
    px = im.load()
    for (x, y), col in img.items():
        if not (0 <= x < W and 0 <= y < H):
            continue
        rgb = tuple(int(col[i:i + 2], 16) for i in (1, 3, 5)) + (255,)
        for yy in range(y * scale, (y + 1) * scale):
            for xx in range(x * scale, (x + 1) * scale):
                px[xx, yy] = rgb
    im.save(path)


def svg(img, W, H, path, bg=None):
    rows = {}
    for (x, y), col in img.items():
        rows.setdefault(y, {})[x] = col
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" shape-rendering="crispEdges">']
    if bg:
        parts.append(f'<rect width="{W}" height="{H}" fill="{bg}"/>')
    for y in sorted(rows):
        xs = sorted(rows[y])
        run_start, run_col, prev = None, None, None
        for x in xs + [None]:
            col = rows[y].get(x) if x is not None else None
            if run_start is not None and (x is None or x != prev + 1 or col != run_col):
                parts.append(f'<rect x="{run_start}" y="{y}" width="{prev - run_start + 1}" height="1" fill="{run_col}"/>')
                run_start = None
            if x is not None and run_start is None:
                run_start, run_col = x, col
            prev = x
    parts.append("</svg>")
    open(path, "w").write("\n".join(parts))


def build(layout, theme):
    if theme == "light":
        palette = [GOLD_HI, GOLD_HI, GOLD, INK, INK]
        inner, ring = INK, GOLD_HI
        bg_fill = "#E9E7E3"
    else:
        palette = [GOLD_HI, GOLD_HI, GOLD, IVORY, IVORY]
        inner, ring = "#0E0E12", GOLD_HI
        bg_fill = "#111318"
    pad = 4
    img = {}
    if layout == "stacked":
        lh = 5 * CELL
        gap = 2 * CELL
        text_h = 2 * lh + gap
        N = text_h + 8
        img.update(emblem(N, pad, pad, inner, ring))
        tx = pad + N + 6
        ty = pad + (N - text_h) // 2
        cells = word_cells("POCKET", tx, ty)
        cells.update(word_cells("HUNTER", tx, ty + lh + gap))
        img.update(wordmark_layers(cells, palette))
        W = tx + word_width("POCKET") + 8 + pad + 2
        H = pad + N + pad
    else:  # horizontal one line
        lh = 5 * CELL
        N = lh + 12
        img.update(emblem(N, pad, pad, inner, ring))
        tx = pad + N + 6
        ty = pad + (N - lh) // 2
        cells = word_cells("POCKET", tx, ty)
        cells.update(word_cells("HUNTER", tx + word_width("POCKET") + 3 * CELL, ty))
        img.update(wordmark_layers(cells, palette))
        W = tx + word_width("POCKET") * 2 + 3 * CELL + 8 + pad + 2
        H = pad + N + pad
    return img, W, H, bg_fill


if __name__ == "__main__":
    for layout in ("stacked", "horizontal"):
        for theme in ("light", "dark"):
            img, W, H, bg = build(layout, theme)
            base = os.path.join(OUT, f"pockethunter-{layout}-{theme}")
            render(img, W, H, 8, (0, 0, 0, 0), base + ".png")
            render(img, W, H, 8, bg, base + "-bg.png")
            svg(img, W, H, base + ".svg")
            print(os.path.basename(base), W * 8, "x", H * 8)
    # emblem alone (icon)
    for theme, inner in (("light", INK), ("dark", "#0E0E12")):
        e = emblem(64, 0, 0, inner, GOLD_HI)
        render(e, 64, 64, 16, (0, 0, 0, 0), os.path.join(OUT, f"pockethunter-icon-{theme}.png"))
        svg(e, 64, 64, os.path.join(OUT, f"pockethunter-icon-{theme}.svg"))
