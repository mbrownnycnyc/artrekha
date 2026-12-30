"""Shared drawing kit for the ANTEX and ARTREKHA diagrams (HTML + inline SVG).

This file is byte-identical in ANTEX/docs/diagrams and ARTREKHA/docs/fleet/diagrams. Change both together.

Design system: cathrynlavery/diagram-design (MIT) default tokens - paper #f5f5f5, ink #2d3142,
muted #4f5d75, accent #bf4520, link #2e5aa8; Instrument Serif / Geist / Geist Mono; orthogonal
connectors with r=8 elbows; labels on opaque masks; 4px grid.

Geometry self-check (Diagram.check): the diagram-design validators are not always available, so every
diagram is also checked here for labels on top of nodes or labels, arrows running through node interiors,
and arrow crossings (crossings are reported as warnings, the rest as errors).
"""

import html
import os

PAPER, INK, MUTED, ACCENT, LINK = "#f5f5f5", "#2d3142", "#4f5d75", "#bf4520", "#2e5aa8"
MONO, SANS = "'Geist Mono', monospace", "'Geist', sans-serif"
OUT = os.path.dirname(os.path.abspath(__file__))

STYLE = {
    "focal": ("rgba(191,69,32,0.08)", ACCENT, "rgba(191,69,32,0.50)", ACCENT),
    "node": ("rgba(45,49,66,0.03)", "rgba(45,49,66,0.30)", "rgba(45,49,66,0.22)", "#5a6580"),
    "ext": ("rgba(79,93,117,0.10)", "#5a6580", "rgba(90,101,128,0.40)", "#5a6580"),
    "sec": ("rgba(45,49,66,0.06)", INK, "rgba(45,49,66,0.40)", INK),
}


def esc(s):
    return html.escape(s, quote=True)


def label_width(text):
    w = int(len(text) * 6.4 + 12)
    return w + (-w % 4)


def _overlap(a, b, pad=0):
    return a[0] < b[0] + b[2] + pad and b[0] < a[0] + a[2] + pad and a[1] < b[1] + b[3] + pad and b[1] < a[1] + a[3] + pad


class Diagram:
    def __init__(self, slug, title, desc, eyebrow, width, height):
        self.slug, self.title, self.desc, self.eyebrow = slug, title, desc, eyebrow
        self.w, self.h = width, height
        self.vy = 0  # viewBox top crop: start just above the first content row
        self.zones, self.arrows, self.labels, self.nodes, self.extra = [], [], [], [], []
        self.node_rects, self.label_rects, self.paths = [], [], []

    # -- primitives ---------------------------------------------------------------------
    def zone(self, x, y, w, h, text):
        tw = label_width(text) - 4
        self.zones.append(
            f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="rgba(45,49,66,0.02)" stroke="rgba(45,49,66,0.14)" stroke-width="0.8" stroke-dasharray="4,3"/>'
            f'<rect x="{x + w // 2 - tw // 2}" y="{y - 6}" width="{tw}" height="12" rx="2" fill="{PAPER}"/>'
            f'<text x="{x + w // 2}" y="{y + 3}" fill="rgba(45,49,66,0.50)" font-size="7" font-family="{MONO}" text-anchor="middle" letter-spacing="0.14em">{esc(text)}</text>')

    def node(self, x, y, w, h, name, sub, tag, kind="node", sub2=""):
        fill, stroke, tagstroke, tagtext = STYLE[kind]
        tw = max(28, label_width(tag) - 8)
        cx = x + w // 2
        ny = y + h // 2 + (-1 if sub2 else 4)  # with a second sub-line, keep the name clear of the tag chip
        self.node_rects.append((x, y, w, h, name))
        parts = [
            f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="6" fill="{PAPER}"/>',
            f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="6" fill="{fill}" stroke="{stroke}" stroke-width="1"/>',
            f'<rect x="{x + 8}" y="{y + 8}" width="{tw}" height="12" rx="2" fill="transparent" stroke="{tagstroke}" stroke-width="0.8"/>',
            f'<text x="{x + 8 + tw // 2}" y="{y + 17}" fill="{tagtext}" font-size="7" font-family="{MONO}" text-anchor="middle" letter-spacing="0.08em">{esc(tag)}</text>',
            f'<text x="{cx}" y="{ny}" fill="{INK}" font-size="12" font-weight="600" font-family="{SANS}" text-anchor="middle">{esc(name)}</text>',
            f'<text x="{cx}" y="{ny + 15}" fill="{MUTED}" font-size="9" font-family="{MONO}" text-anchor="middle">{esc(sub)}</text>',
        ]
        if sub2:
            parts.append(f'<text x="{cx}" y="{ny + 28}" fill="{MUTED}" font-size="9" font-family="{MONO}" text-anchor="middle">{esc(sub2)}</text>')
        for line, width_chars in ((name, 7.4), (sub, 5.5), (sub2, 5.5)):  # text must fit inside the box
            if line and len(line) * width_chars > w - 8:
                self.text_overflow = getattr(self, "text_overflow", []) + [f"text '{line}' may not fit node '{name}' (w={w})"]
        self.nodes.append("".join(parts))

    def arrow(self, pts, text="", kind="muted", dashed=False, seg=None, side="before"):
        color, marker = {"muted": (MUTED, "arrow"), "accent": (ACCENT, "arrow-accent"), "link": (LINK, "arrow-link")}[kind]
        self.paths.append((text or "(unlabelled)", pts))
        d = f"M {pts[0][0]},{pts[0][1]}"
        r = 8
        for i in range(1, len(pts) - 1):
            (px, py), (cx, cy), (nx, ny) = pts[i - 1], pts[i], pts[i + 1]
            sx1, sy1 = (cx > px) - (cx < px), (cy > py) - (cy < py)
            sx2, sy2 = (nx > cx) - (nx < cx), (ny > cy) - (ny < cy)
            d += f" L {cx - sx1 * r},{cy - sy1 * r} Q {cx},{cy} {cx + sx2 * r},{cy + sy2 * r}"
        d += f" L {pts[-1][0]},{pts[-1][1]}"
        dash = ' stroke-dasharray="5,4"' if dashed else ""
        sw = "1.4" if kind == "accent" else "1.2"
        self.arrows.append(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="{sw}"{dash} marker-end="url(#{marker}-{self.slug})"/>')
        if text:
            if seg is None:  # longest segment
                seg = max(range(len(pts) - 1), key=lambda i: abs(pts[i + 1][0] - pts[i][0]) + abs(pts[i + 1][1] - pts[i][1]))
            (x1, y1), (x2, y2) = pts[seg], pts[seg + 1]
            lw = label_width(text)
            if y1 == y2:  # horizontal: label above (or below) with an 8px gap
                lx = (x1 + x2) // 2 - lw // 2
                ly = y1 - 20 if side == "before" else y1 + 8
            else:  # vertical: label beside, 8px gap
                lx = x1 + 8 if side == "before" else x1 - 8 - lw
                ly = (y1 + y2) // 2 - 6
            self.label_rects.append((lx, ly, lw, 12, text))
            self.labels.append(
                f'<rect x="{lx}" y="{ly}" width="{lw}" height="12" rx="2" fill="{PAPER}"/>'
                f'<text x="{lx + lw // 2}" y="{ly + 9}" fill="{color}" font-size="8" font-family="{MONO}" text-anchor="middle" letter-spacing="0.08em">{esc(text)}</text>')

    def legend(self, y, items):
        x = 40
        out = []
        for swatch, text in items:
            if swatch == "accent-line":
                out.append(f'<line x1="{x}" y1="{y}" x2="{x + 24}" y2="{y}" stroke="{ACCENT}" stroke-width="1.4"/>')
            elif swatch == "dashed":
                out.append(f'<line x1="{x}" y1="{y}" x2="{x + 24}" y2="{y}" stroke="{MUTED}" stroke-width="1.2" stroke-dasharray="5,4"/>')
            else:
                fill, stroke = STYLE[swatch][0], STYLE[swatch][1]
                out.append(f'<rect x="{x}" y="{y - 6}" width="24" height="12" rx="2" fill="{fill}" stroke="{stroke}" stroke-width="1"/>')
            out.append(f'<text x="{x + 32}" y="{y + 3}" fill="{MUTED}" font-size="9" font-family="{MONO}">{esc(text)}</text>')
            x += 32 + int(len(text) * 5.6) + 32
            x += -x % 4
        self.legend_right = x
        self.extra.append("".join(out))

    # -- geometry self-check ----------------------------------------------------------------
    def check(self):
        """Return (errors, warnings)."""
        errors, warnings = list(getattr(self, "text_overflow", [])), []
        for i, a in enumerate(self.label_rects):
            for n in self.node_rects:
                if _overlap(a[:4], n[:4]):
                    errors.append(f"label '{a[4]}' overlaps node '{n[4]}'")
            for b in self.label_rects[i + 1:]:
                if _overlap(a[:4], b[:4]):
                    errors.append(f"label '{a[4]}' overlaps label '{b[4]}'")
            if a[0] < 0 or a[0] + a[2] > self.w:
                errors.append(f"label '{a[4]}' leaves the canvas")
        segs = []
        for name, pts in self.paths:
            for k in range(len(pts) - 1):
                (x1, y1), (x2, y2) = pts[k], pts[k + 1]
                if x1 != x2 and y1 != y2:
                    errors.append(f"arrow '{name}' has a diagonal segment")
                segs.append((name, x1, y1, x2, y2))
        for lx, ly, lw, lh, ltext in self.label_rects:  # a label must not sit on any arrow line
            for name, x1, y1, x2, y2 in segs:
                if max(x1, x2) > lx + 1 and min(x1, x2) < lx + lw - 1 and max(y1, y2) > ly + 1 and min(y1, y2) < ly + lh - 1:
                    errors.append(f"label '{ltext}' sits on arrow '{name}'")
        for name, x1, y1, x2, y2 in segs:
            sx0, sx1, sy0, sy1 = min(x1, x2), max(x1, x2), min(y1, y2), max(y1, y2)
            for nx, ny, nw, nh, nname in self.node_rects:
                # shrink by 3px so an arrow that ends on a node's border is not counted
                if sx1 > nx + 3 and sx0 < nx + nw - 3 and sy1 > ny + 3 and sy0 < ny + nh - 3:
                    errors.append(f"arrow '{name}' runs through node '{nname}'")
            if sx0 < 0 or sx1 > self.w or sy1 > self.h:
                errors.append(f"arrow '{name}' leaves the canvas")
        for i, (n1, ax1, ay1, ax2, ay2) in enumerate(segs):
            for n2, bx1, by1, bx2, by2 in segs[i + 1:]:
                if n1 == n2:
                    continue
                # one horizontal and one vertical segment that cross strictly inside both
                for (hx1, hy, hx2, vx, vy1, vy2) in (
                    (min(ax1, ax2), ay1, max(ax1, ax2), bx1, min(by1, by2), max(by1, by2)) if ay1 == ay2 and bx1 == bx2 else (0, 0, 0, 0, 0, 0),
                    (min(bx1, bx2), by1, max(bx1, bx2), ax1, min(ay1, ay2), max(ay1, ay2)) if by1 == by2 and ax1 == ax2 else (0, 0, 0, 0, 0, 0),
                ):
                    if hx1 < vx < hx2 and vy1 < hy < vy2:
                        warnings.append(f"arrows '{n1}' and '{n2}' cross at ({vx},{hy})")
        for kind, rects in (("legend", [(40, 0, getattr(self, "legend_right", 0) - 40, 0)]),):
            if rects[0][2] > self.w - 80:
                errors.append("legend is wider than the canvas")
        return errors, warnings

    # -- output ---------------------------------------------------------------------------
    def svg(self):
        s = self.slug
        defs = "".join(
            f'<marker id="{mid}-{s}" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto"><polygon points="0 0, 8 3, 0 6" fill="{col}"/></marker>'
            for mid, col in (("arrow", MUTED), ("arrow-accent", ACCENT), ("arrow-link", LINK)))
        body = "\n".join(self.zones + self.arrows + self.labels + self.nodes + self.extra)
        return f"""<svg viewBox="0 {self.vy} {self.w} {self.h - self.vy}" xmlns="http://www.w3.org/2000/svg" role="img" aria-labelledby="{s}-title {s}-desc">
<title id="{s}-title">{esc(self.title)}</title>
<desc id="{s}-desc">{esc(self.desc)}</desc>
<defs>{defs}</defs>
<rect x="0" y="{self.vy}" width="{self.w}" height="{self.h - self.vy}" fill="{PAPER}"/>
{body}
</svg>"""

    def render(self):
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{esc(self.title)}</title>
<link href="https://fonts.googleapis.com/css2?family=Instrument+Serif:ital@0;1&family=Geist:wght@400;500;600&family=Geist+Mono:wght@400;500;600&display=swap" rel="stylesheet">
<style>
*, *::before, *::after {{ box-sizing: border-box; margin: 0; padding: 0; }}
body {{ font-family: 'Geist', system-ui, sans-serif; background: {PAPER}; color: {INK}; min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 3rem 2rem; }}
.frame {{ max-width: {self.w + 40}px; width: 100%; }}
.diagram-container {{ width: 100%; overflow-x: auto; }}
.eyebrow {{ font-family: 'Geist Mono', ui-monospace, monospace; font-size: 0.66rem; font-weight: 500; letter-spacing: 0.18em; text-transform: uppercase; color: {MUTED}; margin-bottom: 0.5rem; }}
h1 {{ font-family: 'Instrument Serif', serif; font-size: clamp(1.5rem, 2.4vw + 0.75rem, 2rem); font-weight: 400; letter-spacing: -0.02em; line-height: 1.15; margin-bottom: 1.5rem; }}
svg {{ width: 100%; min-width: {self.w}px; display: block; }}
@media print {{ .diagram-container {{ overflow-x: visible; }} svg {{ min-width: 0; }} }}
</style>
</head>
<body>
<div class="frame">
<p class="eyebrow">{esc(self.eyebrow)}</p>
<h1>{esc(self.title)}</h1>
<div class="diagram-container">
{self.svg()}
</div>
</div>
</body>
</html>
"""


def build_all(diagrams, out_dir=OUT):
    """Write every diagram next to the script; print the geometry check; return the number of errors."""
    total_errors = 0
    for make in diagrams:
        dg = make()
        errors, warnings = dg.check()
        path = os.path.join(out_dir, dg.slug + ".html")
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(dg.render())
        status = "OK" if not errors else f"{len(errors)} ERROR(S)"
        print(f"{dg.slug}.html: {status}, {len(warnings)} warning(s), {len(dg.node_rects)} nodes")
        for msg in errors:
            print("   ERROR:", msg)
        for msg in warnings:
            print("   warn :", msg)
        total_errors += len(errors)
    return total_errors
