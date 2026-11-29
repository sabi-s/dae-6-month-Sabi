"""Shared SVG helper + palette (same style as make_diagrams.py for diagrams 1 and 4)."""
from xml.sax.saxutils import escape

FONT = "Segoe UI, Arial, Helvetica, sans-serif"
NAVY = "#1F3A5F"
ONP_STROKE, ONP_FILL, ONP_DARK = "#2E7D4F", "#EEF7F1", "#1E5E3A"
CLD_STROKE, CLD_FILL, CLD_DARK = "#1E6BB8", "#EEF5FC", "#124E8A"
GOV_STROKE, GOV_FILL, GOV_DARK = "#6B4FBB", "#F3EFFC", "#4B3394"
AMB_STROKE, AMB_FILL, AMB_DARK = "#B7791F", "#FFF7E6", "#8A5A12"
RED_STROKE, RED_FILL, RED_DARK = "#B83B3B", "#FDEEEE", "#8A2323"
GREY = "#5B6573"


class SVG:
    def __init__(self, w, h):
        self.w, self.h, self.parts = w, h, []

    def add(self, s):
        self.parts.append(s)

    def rect(self, x, y, w, h, stroke, fill, rx=12, sw=2, dash=None):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        self.add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{d}/>')

    def text(self, x, y, s, size=15, color="#222", weight="normal", anchor="start", italic=False):
        st = ' font-style="italic"' if italic else ""
        self.add(f'<text x="{x}" y="{y}" font-family="{FONT}" font-size="{size}" fill="{color}" '
                 f'font-weight="{weight}" text-anchor="{anchor}"{st}>{escape(s)}</text>')

    def lines(self, x, y, items, size=15, color="#222", gap=None, anchor="start"):
        gap = gap or int(size * 1.45)
        for i, it in enumerate(items):
            if isinstance(it, tuple):
                s, kw = it[0], it[1]
            else:
                s, kw = it, {}
            self.text(x, y + i * gap, s, size=kw.get("size", size), color=kw.get("color", color),
                      weight=kw.get("weight", "normal"), anchor=anchor, italic=kw.get("italic", False))
        return y + len(items) * gap

    def box(self, x, y, w, h, title, body, stroke, fill, dark, size=15, center=False, sw=2, dash=None, title_size=None):
        self.rect(x, y, w, h, stroke, fill, sw=sw, dash=dash)
        tx = x + w / 2 if center else x + 18
        anchor = "middle" if center else "start"
        ts = title_size or size + 3
        self.text(tx, y + 32, title, size=ts, color=dark, weight="bold", anchor=anchor)
        self.lines(tx, y + 32 + ts + 8, body, size=size, anchor=anchor)

    def arrow(self, pts, color=GREY, sw=2.5, dash=None, head=True, both=False):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        p = " ".join(f"{a},{b}" for a, b in pts)
        me = f' marker-end="url(#ah-{color[1:]})"' if head else ""
        ms = f' marker-start="url(#ahs-{color[1:]})"' if both else ""
        self.add(f'<polyline points="{p}" fill="none" stroke="{color}" stroke-width="{sw}"{d}{me}{ms}/>')

    def label(self, x, y, s, color=GREY, size=13, anchor="middle", weight="bold"):
        self.add(f'<text x="{x}" y="{y}" font-family="{FONT}" font-size="{size}" fill="white" stroke="white" '
                 f'stroke-width="5" font-weight="{weight}" text-anchor="{anchor}">{escape(s)}</text>')
        self.text(x, y, s, size=size, color=color, weight=weight, anchor=anchor)

    def pill(self, x, y, w, h, s, stroke, fill, dark, size=15):
        self.rect(x, y, w, h, stroke, fill, rx=h / 2)
        self.text(x + w / 2, y + h / 2 + size * 0.35, s, size=size, color=dark, weight="bold", anchor="middle")

    def render(self):
        colors = [GREY, ONP_STROKE, CLD_STROKE, GOV_STROKE, AMB_STROKE, RED_STROKE, NAVY]
        defs = []
        for c in colors:
            defs.append(f'<marker id="ah-{c[1:]}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
                        f'orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{c}"/></marker>')
            defs.append(f'<marker id="ahs-{c[1:]}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
                        f'orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{c}"/></marker>')
        return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.w}" height="{self.h}" '
                f'viewBox="0 0 {self.w} {self.h}">\n<defs>{"".join(defs)}</defs>\n'
                f'<rect width="100%" height="100%" fill="white"/>\n' + "\n".join(self.parts) + "\n</svg>\n")
