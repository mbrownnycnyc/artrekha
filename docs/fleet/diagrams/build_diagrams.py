"""Build the ARTREKHA fleet diagrams as self-contained HTML + inline SVG.

Design system: cathrynlavery/diagram-design (MIT) default tokens - paper #f5f5f5, ink #2d3142,
muted #4f5d75, accent #bf4520, link #2e5aa8; Instrument Serif / Geist / Geist Mono; orthogonal
connectors with r=8 elbows; labels on opaque masks; 4px grid; <= 9 nodes per diagram.
Validate with the skill's scripts/self_check.py and scripts/verify_geometry.py.

Run:  python -I build_diagrams.py   (writes *.html next to this file)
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


class Diagram:
    def __init__(self, slug, title, desc, eyebrow, width, height):
        self.slug, self.title, self.desc, self.eyebrow = slug, title, desc, eyebrow
        self.w, self.h = width, height
        self.vy = 0  # viewBox top crop: start just above the first content row
        self.zones, self.arrows, self.labels, self.nodes, self.extra = [], [], [], [], []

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
        ny = y + h // 2 + (-4 if sub2 else 4)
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
        self.nodes.append("".join(parts))

    def arrow(self, pts, text="", kind="muted", dashed=False, seg=None, side="before"):
        color, marker = {"muted": (MUTED, "arrow"), "accent": (ACCENT, "arrow-accent"), "link": (LINK, "arrow-link")}[kind]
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
        self.extra.append("".join(out))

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


def fleet_architecture():
    d = Diagram("fleet-architecture", "ARTEX fleet: one cell and its shared services",
                "Architecture of one ARTREKHA cell: the control plane signs the gateway policy, ARTEX reaches targets only through the gateway, and model and research traffic go through LiteLLM and Tyk.",
                "Architecture - ARTREKHA", 1160, 640)
    d.vy = 136
    d.zone(488, 196, 432, 104, "CELL NETWORK NAMESPACE")
    d.arrow([(152, 248), (248, 248)], "APPROVE")
    d.arrow([(408, 248), (504, 248)], "ENFORCER")
    d.arrow([(656, 248), (752, 248)], "ALL TRAFFIC")
    d.arrow([(904, 248), (1000, 248)], "SIGNED ONLY")
    d.arrow([(312, 216), (312, 168), (828, 168), (828, 216)], "ED25519 POLICY", kind="accent", seg=1)
    d.arrow([(556, 280), (556, 376)], "PROMPTS", side="after")
    d.arrow([(580, 440), (580, 520)], "API", kind="link")
    d.arrow([(504, 408), (312, 408), (312, 280)], "STEER EVENTS", seg=0, side="after")
    d.arrow([(620, 280), (620, 344), (828, 344), (828, 376)], "MCP", seg=1)
    d.arrow([(904, 408), (1000, 408)], "RESEARCH")
    d.node(40, 216, 112, 64, "Operator", "+ approver (SoD)", "EXT", "ext")
    d.node(248, 216, 160, 64, "Control plane", "gates, signing", "CELL", "focal", "steering, TTL")
    d.node(504, 216, 152, 64, "ARTEX", "planner + workers", "AGENT")
    d.node(752, 216, 152, 64, "Cell gateway", "nftables OUTPUT", "SEC", "sec", "scoped DNS")
    d.node(1000, 216, 120, 64, "Targets", "signed scope", "EXT", "ext")
    d.node(504, 376, 152, 64, "LiteLLM", "virtual key, budget", "SHARED", sub2="artex_steer")
    d.node(504, 520, 152, 64, "Model providers", "or artex-private", "EXT", "ext")
    d.node(752, 376, 152, 64, "Tyk MCP rail", "per-cell key", "SHARED", sub2="-> OSINT shim")
    d.node(1000, 376, 120, 64, "Argus", "SpiderFoot", "SHARED", sub2="review queue")
    d.legend(616, [("focal", "signing authority"), ("accent-line", "signed policy path"), ("sec", "enforcement boundary"), ("ext", "outside the fleet")])
    return d


def scope_lifecycle():
    d = Diagram("scope-lifecycle", "Scope lifecycle of one target",
                "State machine for one host or IP: discovered, reviewed as a candidate, promoted into the draft scope, signed at Gate 3 by a second person, enforced by the gateway, then locked down at TTL or by the operator.",
                "State machine - ARTREKHA", 1072, 480)
    d.vy = 104
    d.arrow([(168, 232), (256, 232)], "SUBMIT")
    d.arrow([(384, 232), (472, 232)], "PROMOTE")
    d.arrow([(600, 232), (688, 232)], "SIGN", kind="accent")
    d.arrow([(816, 232), (904, 232)], "LOAD NFT")
    d.arrow([(320, 264), (320, 360)], "REJECT")
    d.arrow([(968, 264), (968, 360)], "TTL / KILL")
    d.arrow([(944, 200), (944, 136), (304, 136), (304, 200)], "OUT-OF-SCOPE ASK", seg=1)
    d.node(40, 200, 128, 64, "Discovered", "OSINT, agent,", "IN")
    d.node(256, 200, 128, 64, "Candidate", "review queue", "QUEUE", sub2="not reachable")
    d.node(472, 200, 128, 64, "Draft scope", "operator edit", "DRAFT")
    d.node(688, 200, 128, 64, "Signed", "2nd person", "GATE 3", "focal", "Ed25519 + TTL")
    d.node(904, 200, 128, 64, "Enforcing", "nftables + DNS", "LIVE", "sec")
    d.node(256, 360, 128, 64, "Rejected", "with a note", "END", "ext")
    d.node(904, 360, 128, 64, "Locked down", "infra-only policy", "END", "ext")
    d.legend(456, [("focal", "separation of duties"), ("sec", "enforced at the gateway"), ("ext", "terminal state")])
    return d


def engagement_steps():
    d = Diagram("engagement-steps", "One engagement in one ARTEX cell",
                "Six stages of an engagement: provision with the wizard, scope and passive OSINT, second-person approval, testing under steering, widening scope by re-signing, and closing with lockdown and a report.",
                "Steps - ARTREKHA", 1152, 320)
    d.vy = 80
    steps = [
        ("Provision", "wizard plan + hash", "LOCKDOWN at boot", "node"),
        ("Scope + OSINT", "RoE roots, passive", "Gates 1-2, risks", "node"),
        ("Approve", "2nd person signs", "Ed25519, TTL", "focal"),
        ("Test", "ARTEX in cell netns", "steering active", "node"),
        ("Widen scope", "candidate -> draft", "re-sign (new SoD)", "node"),
        ("Close", "TTL / kill switch", "report, lessons", "node"),
    ]
    x = 40
    for i, (name, s1, s2, kind) in enumerate(steps):
        if i:
            d.arrow([(x - 32, 160), (x, 160)], kind="accent" if i == 3 else "muted")
        d.node(x, 112, 152, 96, name, s1, f"0{i + 1}", kind, s2)
        x += 184
    d.legend(272, [("focal", "the only step that grants reach"), ("accent-line", "signed scope takes effect")])
    return d


def steering_flow():
    d = Diagram("steering-flow", "ARTEX steering: from target output to course correction",
                "Target responses reach ARTEX as tool output; the LiteLLM guardrail sanitises and labels them before the model sees them, posts events to the control plane, which pushes deny constraints, URL blocks and pauses back into ARTEX.",
                "Data flow - ARTREKHA", 968, 520)
    d.vy = 168
    d.arrow([(168, 232), (264, 232)], "RESPONSE")
    d.arrow([(416, 220), (512, 220)], "PROMPT")
    d.arrow([(512, 244), (416, 244)], "TOOL CALLS", dashed=True, side="after")
    d.arrow([(680, 232), (776, 232)], "SANITISED", kind="accent")
    d.arrow([(596, 264), (596, 376)], "EVENTS")
    d.arrow([(512, 408), (340, 408), (340, 264)], "CONSTRAINTS", seg=0, side="after")
    d.arrow([(680, 408), (776, 408)], "STATE")
    d.node(40, 200, 128, 64, "Target", "flags, injections,", "EXT", "ext", "tarpits, blocks")
    d.node(264, 200, 152, 64, "ARTEX worker", "tool output", "AGENT")
    d.node(512, 200, 168, 64, "artex_steer", "quote, label, collapse", "LITELLM", "focal", "own key -> blocked")
    d.node(776, 200, 152, 64, "Model", "sees labelled data", "EXT", "ext")
    d.node(512, 376, 168, 64, "Steering engine", "constraint, block, pause", "CELL", sub2="flag registry")
    d.node(776, 376, 152, 64, "Console", "Enforcement > Steering", "UI")
    d.legend(496, [("focal", "the chokepoint"), ("accent-line", "what the model sees"), ("dashed", "model output back to ARTEX")])
    return d


def enforcement_layers():
    d = Diagram("enforcement-layers", "Where each control lives, highest layer first",
                "Layer stack of the controls around ARTEX: human authority, the LiteLLM chokepoint, steering through the ARTEX API, ARTEX's own guard, scoped DNS, and the signed gateway firewall, with how each one fails.",
                "Layer stack - ARTREKHA", 1000, 560)
    layers = [
        ("Human authority", "two-person Gate 3, Operation risks, flag registry", "BLOCKS SIGNING", "node"),
        ("Model chokepoint", "LiteLLM artex_steer, per-cell key budget", "OPEN / KEY CLOSED", "node"),
        ("Steering", "deny constraints, URL blocks, pause via ARTEX API", "ADVISORY", "node"),
        ("ARTEX guard", "argv rules, target gate, prove_goal provenance", "ADVISORY", "node"),
        ("Scoped DNS", "signed names only, NXDOMAIN otherwise", "FAILS CLOSED", "sec"),
        ("Cell gateway", "signed (ip, proto, port), OUTPUT hook, noise ceiling", "FAILS CLOSED", "focal"),
    ]
    y = 40
    for i, (name, desc, fails, kind) in enumerate(layers):
        fill, stroke, tagstroke, tagtext = STYLE[kind]
        d.nodes.append(
            f'<rect x="40" y="{y}" width="920" height="64" rx="6" fill="{PAPER}"/>'
            f'<rect x="40" y="{y}" width="920" height="64" rx="6" fill="{fill}" stroke="{stroke}" stroke-width="1"/>'
            f'<text x="64" y="{y + 28}" fill="{INK}" font-size="12" font-weight="600" font-family="{SANS}">{esc(name)}</text>'
            f'<text x="64" y="{y + 44}" fill="{MUTED}" font-size="9" font-family="{MONO}">L{6 - i}</text>'
            f'<text x="256" y="{y + 36}" fill="{MUTED}" font-size="10" font-family="{MONO}">{esc(desc)}</text>'
            f'<rect x="{936 - label_width(fails)}" y="{y + 26}" width="{label_width(fails)}" height="12" rx="2" fill="transparent" stroke="{tagstroke}" stroke-width="0.8"/>'
            f'<text x="{936 - label_width(fails) // 2}" y="{y + 35}" fill="{tagtext}" font-size="7" font-family="{MONO}" text-anchor="middle" letter-spacing="0.08em">{esc(fails)}</text>')
        y += 76
    d.extra.append(f'<text x="40" y="{y + 16}" fill="{MUTED}" font-size="13" font-style="italic" font-family="\'Instrument Serif\', serif">The bottom two bind every socket ARTEX and its tools open; everything above them explains and narrows.</text>')
    d.legend(y + 48, [("focal", "authoritative boundary"), ("sec", "fails closed"), ("node", "advisory or fails open")])
    return d


ALL = (fleet_architecture, scope_lifecycle, engagement_steps, steering_flow, enforcement_layers)

if __name__ == "__main__":
    for build in ALL:
        dg = build()
        path = os.path.join(OUT, dg.slug + ".html")
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(dg.render())
        print("wrote", path)
