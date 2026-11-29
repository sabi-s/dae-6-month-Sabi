"""Generate diagram 1 (hybrid architecture) and diagram 4 (hybrid JML workflow) as SVG."""
import os
import sys
from xml.sax.saxutils import escape

OUT = sys.argv[1] if len(sys.argv) > 1 else "."
FONT = "Segoe UI, Arial, Helvetica, sans-serif"

# palette
NAVY = "#1F3A5F"
ONP_STROKE, ONP_FILL, ONP_DARK = "#2E7D4F", "#EEF7F1", "#1E5E3A"
CLD_STROKE, CLD_FILL, CLD_DARK = "#1E6BB8", "#EEF5FC", "#124E8A"
GOV_STROKE, GOV_FILL, GOV_DARK = "#6B4FBB", "#F3EFFC", "#4B3394"
AMB_STROKE, AMB_FILL, AMB_DARK = "#B7791F", "#FFF7E6", "#8A5A12"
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
        # white halo behind label
        self.add(f'<text x="{x}" y="{y}" font-family="{FONT}" font-size="{size}" fill="white" stroke="white" '
                 f'stroke-width="5" font-weight="{weight}" text-anchor="{anchor}">{escape(s)}</text>')
        self.text(x, y, s, size=size, color=color, weight=weight, anchor=anchor)

    def diamond(self, cx, cy, w, h, lines_, stroke, fill, dark, size=14):
        pts = f"{cx},{cy - h/2} {cx + w/2},{cy} {cx},{cy + h/2} {cx - w/2},{cy}"
        self.add(f'<polygon points="{pts}" fill="{fill}" stroke="{stroke}" stroke-width="2"/>')
        y0 = cy - (len(lines_) - 1) * size * 0.7 + size * 0.35
        self.lines(cx, y0, [(l, {"weight": "bold", "color": dark}) for l in lines_], size=size,
                   gap=int(size * 1.4), anchor="middle")

    def pill(self, x, y, w, h, s, stroke, fill, dark, size=15):
        self.rect(x, y, w, h, stroke, fill, rx=h / 2)
        self.text(x + w / 2, y + h / 2 + size * 0.35, s, size=size, color=dark, weight="bold", anchor="middle")

    def para(self, x, y, w, h, title, body, stroke, fill, dark, size=14):
        k = 22
        pts = f"{x + k},{y} {x + w},{y} {x + w - k},{y + h} {x},{y + h}"
        self.add(f'<polygon points="{pts}" fill="{fill}" stroke="{stroke}" stroke-width="2"/>')
        self.text(x + w / 2, y + 28, title, size=size + 1, color=dark, weight="bold", anchor="middle")
        self.lines(x + w / 2, y + 50, body, size=size, anchor="middle")

    def render(self):
        colors = [GREY, ONP_STROKE, CLD_STROKE, GOV_STROKE, AMB_STROKE, NAVY]
        defs = []
        for c in colors:
            defs.append(f'<marker id="ah-{c[1:]}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
                        f'orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{c}"/></marker>')
            defs.append(f'<marker id="ahs-{c[1:]}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
                        f'orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{c}"/></marker>')
        return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.w}" height="{self.h}" '
                f'viewBox="0 0 {self.w} {self.h}">\n<defs>{"".join(defs)}</defs>\n'
                f'<rect width="100%" height="100%" fill="white"/>\n' + "\n".join(self.parts) + "\n</svg>\n")


# =====================================================================================
# Diagram 1 - hybrid architecture
# =====================================================================================
def diagram1():
    s = SVG(2000, 1215)
    s.text(1000, 58, "AccessGuard Health — Hybrid IAM Architecture (as-built)", size=34, color=NAVY, weight="bold", anchor="middle")
    s.text(1000, 96, "Two separate identity systems — on-premises Samba AD and Microsoft Entra ID — run by one IAM process · no directory sync",
           size=18, color=GREY, anchor="middle")

    # HR + analyst
    s.para(780, 130, 440, 78, "HR / managers", ["HR feed (CSV) · access requests"], GOV_STROKE, GOV_FILL, GOV_DARK)
    s.arrow([(1000, 208), (1000, 246)], color=GOV_STROKE)
    s.box(600, 248, 800, 125, "IAM analyst / IT admin", [
        "Tickets IAM-0001 – 0004 · changes HVMC-JML-201 – 206 · RBAC matrix (rbac_matrix.json)",
        "User Access Matrix v2 · quarterly access reviews (HVMC-AR-2026-Q4)",
        "Every change: dry run / before-state → apply → after-test → evidence",
    ], GOV_STROKE, GOV_FILL, GOV_DARK, size=15, center=True)

    # ---------------- on-prem container ----------------
    ox, oy, ow, oh = 40, 470, 860, 615
    s.rect(ox, oy, ow, oh, ONP_STROKE, "#FAFDFB", rx=16, sw=2.5, dash="10 6")
    s.text(ox + 24, oy + 38, "On-premises lab · domain HVMC.LAN", size=22, color=ONP_DARK, weight="bold")
    s.text(ox + 24, oy + 66, "MacBook Air host · VirtualBox VMs · host-only network 192.168.56.0/24", size=15, color=GREY)

    s.box(70, 560, 500, 290, "hvmc-dc01 · 192.168.56.10", [
        ("Samba 4.19 AD DC · Ubuntu Server 24.04.5", {"color": GREY}),
        "",
        ("Services", {"weight": "bold", "color": ONP_DARK}),
        "DNS · Kerberos KDC · LDAP · SMB",
        ("Directory", {"weight": "bold", "color": ONP_DARK}),
        "OU=Users → department OUs (incl. Contractors)",
        "33 accounts (Week 5 roster) · 10 SG-* groups",
        ("Policy & host security", {"weight": "bold", "color": ONP_DARK}),
        "Passwords 12+ chars · 90-day max · lockout after 5",
        "UFW default deny · fail2ban (sshd jail)",
    ], ONP_STROKE, ONP_FILL, ONP_DARK, size=15)

    s.box(600, 560, 270, 290, "SMB file shares", [
        "EHR",
        "Payroll",
        "PharmacySystem",
        "VPN · ITAdmin",
        "",
        ("Access only through", {"color": GREY}),
        ("SG-* group membership", {"color": GREY}),
        ("e.g. SG-Nursing-EHR-RW", {"color": GREY}),
    ], ONP_STROKE, ONP_FILL, ONP_DARK, size=15)

    s.box(70, 925, 500, 125, "hvmc-client01", [
        "Ubuntu Server 24.04.5 · domain member",
        "Tests with smbclient as HVMC\\<user>",
    ], ONP_STROKE, ONP_FILL, ONP_DARK, size=15)
    s.arrow([(320, 925), (320, 854)], color=ONP_STROKE)
    s.label(390, 896, "Kerberos · LDAP", color=ONP_DARK)
    s.arrow([(570, 985), (735, 985), (735, 854)], color=ONP_STROKE)
    s.label(735, 1015, "SMB (share ACLs)", color=ONP_DARK)

    # ---------------- cloud container ----------------
    cx, cy, cw, ch = 1100, 470, 860, 615
    s.rect(cx, cy, cw, ch, CLD_STROKE, "#FAFCFF", rx=16, sw=2.5, dash="10 6")
    s.text(cx + 24, cy + 38, "Microsoft cloud", size=22, color=CLD_DARK, weight="bold")
    s.text(cx + 24, cy + 66, "Tenant: Default Directory (*.onmicrosoft.com) · Azure subscription 1 · East US", size=15, color=GREY)

    s.rect(1130, 560, 800, 200, CLD_STROKE, CLD_FILL)
    s.text(1148, 592, "Microsoft Entra ID (identity plane)", size=18, color=CLD_DARK, weight="bold")
    s.lines(1148, 626, [
        "39 users · 2 break-glass accounts",
        "SG-<Dept>-<App>-<Access> role groups",
        "10 enterprise apps · app roles from groups",
        "Help-desk admin (least privilege)",
        "Workload identity: HVMC Lab Results Sync",
        ("  (certificate credential)", {"color": GREY}),
    ], size=15)
    s.lines(1545, 626, [
        "Conditional Access: 13 designed,",
        "  2 deployed — report-only",
        "Entra ID P2 trial · ends 17 Dec 2026",
        "Access reviews: Q4 + R2 (0 new findings)",
        "Lifecycle automation from HR feed",
        ("  + daily leaver check (Step 8b)", {"color": GREY}),
    ], size=15)

    s.rect(1130, 820, 800, 230, CLD_STROKE, CLD_FILL)
    s.text(1148, 852, "Azure subscription (resource plane) — staff access via Azure RBAC on groups", size=18, color=CLD_DARK, weight="bold")
    s.lines(1148, 886, [
        ("HVMC-CloudSecurity-RG", {"weight": "bold"}),
        "HVMC-Prod-VNet · Web / App / Data NSGs",
        "hvmcehrstorage (ePHI) · hvmcseclogsc36407",
        ("HVMC-KeyVault-RG", {"weight": "bold"}),
        "hvmc-accessguard-kv (RBAC, audit logs)",
    ], size=15)
    s.lines(1545, 886, [
        ("Monitoring & governance", {"weight": "bold"}),
        "HVMC-SecOps-LAW · Microsoft Sentinel",
        "Defender for Cloud (free) · 9 alert rules",
        "Azure Policy: Guardrails · HIPAA ·",
        "  Mandatory-Tags · $10/month budget",
    ], size=15)
    s.arrow([(1530, 760), (1530, 816)], color=CLD_STROKE)
    s.label(1665, 794, "access token → Azure RBAC", color=CLD_DARK)

    # analyst -> both sides (arrows end at the container edge, clear of the headings)
    s.arrow([(600, 310), (470, 310), (470, 466)], color=GOV_STROKE)
    s.label(470, 430, "samba-tool over SSH", color=GOV_DARK)
    s.arrow([(1400, 310), (1530, 310), (1530, 466)], color=GOV_STROKE)
    s.label(1530, 430, "Graph API · PowerShell · portal", color=GOV_DARK)

    # no-sync link
    s.arrow([(900, 735), (1100, 735)], color=AMB_STROKE, dash="8 6", head=False)
    s.rect(912, 600, 176, 270, AMB_STROKE, AMB_FILL, sw=2, dash="6 4")
    s.lines(1000, 634, [
        ("NO SYNC", {"weight": "bold", "color": AMB_DARK, "size": 17}),
        "Same people are",
        "set up separately",
        "in each system by",
        "the same JML process",
        "",
        ("IAM-0002 ↔ JML-202", {"weight": "bold", "color": AMB_DARK, "size": 14}),
        ("IAM-0003 ↔ JML-203", {"weight": "bold", "color": AMB_DARK, "size": 14}),
    ], size=14, anchor="middle", gap=22)

    # legend
    ly = 1130
    s.rect(40, ly - 30, 1920, 90, "#C9D1DB", "#FBFCFD", rx=10, sw=1.2)
    items = [(ONP_STROKE, ONP_FILL, "On-premises (Samba AD)"), (CLD_STROKE, CLD_FILL, "Microsoft cloud (Entra ID / Azure)"),
             (GOV_STROKE, GOV_FILL, "IAM process & governance"), (AMB_STROKE, AMB_FILL, "Manual alignment — no technical link")]
    x = 70
    for st, fi, lab in items:
        s.rect(x, ly - 8, 34, 22, st, fi, rx=5)
        s.text(x + 46, ly + 9, lab, size=15, color="#333")
        x += 430
    s.text(70, ly + 42, "As-built 28 Nov 2026 (read-only Azure / Graph checks + repo evidence). Load balancer, NAT gateway and Bastion "
           "were removed (31 Oct / 5 Nov) and are not shown.", size=13, color=GREY, italic=True)
    return s.render()


# =====================================================================================
# Diagram 4 - hybrid joiner / mover / leaver workflow (swimlanes)
# =====================================================================================
def diagram4():
    W, H = 2200, 1290
    s = SVG(W, H)
    s.text(W / 2, 58, "AccessGuard Health — Joiner / Mover / Leaver Workflow (on-premises + cloud)", size=34, color=NAVY,
           weight="bold", anchor="middle")
    s.text(W / 2, 96, "One process, applied to both identity systems · real tickets from the project shown in each step",
           size=18, color=GREY, anchor="middle")

    LX, LW = 30, 210          # lane label column
    X0 = LX + LW + 20         # content start
    lanes = [
        ("Trigger &\ndecision", 125, 185, GOV_STROKE, "#FBFAFE", GOV_DARK),
        ("On-premises\nSamba AD\n(HVMC.LAN)", 320, 200, ONP_STROKE, "#F7FCF9", ONP_DARK),
        ("Cloud\nMicrosoft Entra ID", 535, 200, CLD_STROKE, "#F6FAFE", CLD_DARK),
        ("Cloud\nAzure RBAC", 750, 105, CLD_STROKE, "#F6FAFE", CLD_DARK),
        ("Sign-in\ncontrols", 865, 105, AMB_STROKE, "#FFFCF5", AMB_DARK),
        ("Evidence &\nreview", 980, 225, GOV_STROKE, "#FBFAFE", GOV_DARK),
    ]
    for name, y, h, st, fi, dk in lanes:
        s.rect(LX, y, W - 2 * LX, h, st, fi, rx=10, sw=1.5)
        s.rect(LX, y, LW, h, st, "white", rx=10, sw=1.5)
        parts = name.split("\n")
        y0 = y + h / 2 - (len(parts) - 1) * 13 + 7
        s.lines(LX + LW / 2, y0, [(p, {"weight": "bold", "color": dk}) for p in parts], size=18, gap=26, anchor="middle")

    # columns
    CW, GAP = 600, 35
    cols = [X0 + 20 + i * (CW + GAP) for i in range(3)]
    ccx = [c + CW / 2 for c in cols]

    # --- trigger lane
    s.pill(X0 + 20, 175, 120, 50, "Start", NAVY, NAVY, "white", size=17)
    s.arrow([(X0 + 140, 200), (X0 + 178, 200)], color=GOV_STROKE)
    s.para(X0 + 180, 150, 380, 100, "Identity event", ["HR feed CSV row or manager request", "(hire · transfer · termination)"],
           GOV_STROKE, "white", GOV_DARK, size=14)
    s.arrow([(X0 + 560, 200), (X0 + 598, 200)], color=GOV_STROKE)
    s.box(X0 + 600, 150, 380, 100, "Look up role in RBAC matrix", ["department + job → SG-* groups", "(rbac_matrix.json)"],
          GOV_STROKE, "white", GOV_DARK, size=14, center=True, title_size=16)
    s.arrow([(X0 + 980, 200), (X0 + 1048, 200)], color=GOV_STROKE)
    dcx = X0 + 1140
    s.diamond(dcx, 200, 180, 110, ["Event", "type?"], AMB_STROKE, AMB_FILL, AMB_DARK, size=16)
    s.box(X0 + 1290, 140, 600, 125, "Automation (cloud)", [
        "Invoke-HvmcLifecycle.ps1 reads the HR feed (JML-204 – 206)",
        "Builds the plan from the RBAC matrix · dry run by default",
        "Changes only with -Apply · events already done are skipped",
    ], GOV_STROKE, "white", GOV_DARK, size=14, title_size=16)
    # branches down to the three columns
    for i, (c, lab) in enumerate(zip(ccx, ["Joiner", "Mover", "Leaver"])):
        s.arrow([(dcx, 255), (dcx, 288), (c, 288), (c, 331)], color=AMB_STROKE)
        s.pill(c - 70, 273, 140, 30, lab.upper(), AMB_STROKE, AMB_FILL, AMB_DARK, size=14)

    # --- on-prem lane
    onp = [
        ("IAM-0001 · Emma Walsh, Nurse", [
            "Confirm account does not exist",
            "samba-tool user create → OU=Nursing",
            "Add to SG-Nursing-EHR-RW (7 → 8 members)",
            ("Test: EHR allowed · Payroll refused", {"weight": "bold", "color": ONP_DARK}),
        ]),
        ("IAM-0002 · Noah Fischer, Nursing → Pharmacy", [
            "Remove SG-Nursing-EHR-RW FIRST",
            "Add SG-Pharmacy-PharmacySystem-RW",
            "Move to OU=Pharmacy",
            ("Test: EHR write refused, read allowed;", {"weight": "bold", "color": ONP_DARK}),
            ("PharmacySystem write allowed", {"weight": "bold", "color": ONP_DARK}),
        ]),
        ("IAM-0003 · Carlos Diaz, contractor", [
            "Disable FIRST (userAccountControl 512 → 514)",
            "Then remove SG-Contractors-VPN-Read",
            "Keep account in OU=Contractors for audit",
            ("Test: sign-in refused", {"weight": "bold", "color": ONP_DARK}),
            ("(NT_STATUS_ACCOUNT_DISABLED)", {"weight": "bold", "color": ONP_DARK}),
        ]),
    ]
    for c, (t, b) in zip(cols, onp):
        s.box(c, 335, CW, 170, t, b, ONP_STROKE, ONP_FILL, ONP_DARK, size=15, title_size=17)

    # --- entra lane
    ent = [
        ("HVMC-JML-201 · Olivia Bennett, Registered Nurse", [
            "Create user: random password,",
            "  change forced at first sign-in",
            "Set manager · add department SG-* groups",
            "App roles synced from groups (Step 3 tool)",
            ("Different joiner from IAM-0001", {"color": GREY, "italic": True}),
        ]),
        ("HVMC-JML-202 · Noah Fischer → Pharmacy Tech", [
            "Update department, title and manager",
            "Remove old role's groups FIRST,",
            "  then add the new role's groups",
            "(no moment with both roles' access)",
            ("Same transfer as IAM-0002", {"color": GREY, "italic": True}),
        ]),
        ("HVMC-JML-203 · Carlos Diaz, contractor", [
            "Record leave date",
            "Disable sign-in · revoke sessions",
            "Remove all SG-* groups",
            "(admin-role accounts are never touched)",
            ("Same leaver as IAM-0003", {"color": GREY, "italic": True}),
        ]),
    ]
    for c, cxm, (t, b) in zip(cols, ccx, ent):
        s.arrow([(cxm, 505), (cxm, 546)], color=GREY)
        s.box(c, 550, CW, 170, t, b, CLD_STROKE, CLD_FILL, CLD_DARK, size=15, title_size=17)
        s.arrow([(cxm, 720), (cxm, 761)], color=GREY)

    # --- azure rbac lane (wide)
    s.rect(X0 + 20, 765, 3 * CW + 2 * GAP, 75, CLD_STROKE, CLD_FILL)
    s.text(X0 + 40, 795, "Staff access to Azure resources is granted to Entra groups, not individuals", size=17, color=CLD_DARK, weight="bold")
    s.text(X0 + 40, 824, "e.g. SG-IT-KeyVault-Admin → Key Vault Administrator · SG-Security-KeyVault-Read → Key Vault Reader — "
           "so the group changes above carry through to Azure automatically", size=15)
    for cxm in ccx:
        s.arrow([(cxm, 840), (cxm, 876)], color=GREY)

    # --- controls lane (wide)
    s.rect(X0 + 20, 880, 3 * CW + 2 * GAP, 75, AMB_STROKE, AMB_FILL)
    s.text(X0 + 40, 910, "MFA + Conditional Access at every sign-in (cloud)", size=17, color=AMB_DARK, weight="bold")
    s.text(X0 + 40, 939, "Designed: 13 policies · deployed: 2 (CA001 block legacy auth, CA002 phishing-resistant MFA for admins) — "
           "both report-only as of 28 Nov 2026 · on-premises: password policy + lockout after 5 attempts", size=15)
    # merge all three columns into one bus, then into "Close the ticket"
    for cxm in ccx:
        s.arrow([(cxm, 955), (cxm, 995)], color=GREY, head=False)
    s.arrow([(ccx[0], 995), (ccx[2], 995)], color=GREY, head=False)
    s.arrow([(ccx[0], 995), (ccx[0], 1016)], color=GREY)

    # --- evidence lane
    ey = 1020
    s.box(X0 + 20, ey, 420, 140, "Close the ticket", [
        "Before / after evidence attached",
        "User Access Matrix v2 updated",
        "(32 / 32 accounts match)",
    ], GOV_STROKE, "white", GOV_DARK, size=15, title_size=17)
    s.arrow([(X0 + 440, ey + 70), (X0 + 478, ey + 70)], color=GOV_STROKE)
    s.box(X0 + 480, ey, 500, 140, "Daily leaver check (cloud)", [
        "Invoke-HvmcLeaverCheck.ps1",
        "Leave date passed → disable, revoke, remove groups",
        "Disabled but still in groups → remove groups",
        "Contractor with no end date → warning",
    ], GOV_STROKE, "white", GOV_DARK, size=15, title_size=17)
    s.arrow([(X0 + 980, ey + 70), (X0 + 1008, ey + 70)], color=GOV_STROKE)
    qx = X0 + 1110
    s.diamond(qx, ey + 70, 200, 130, ["Quarterly", "access review", "due?"], AMB_STROKE, AMB_FILL, AMB_DARK, size=15)
    s.arrow([(qx + 100, ey + 70), (qx + 128, ey + 70)], color=AMB_STROKE)
    s.label(qx + 114, ey + 58, "Yes", color=AMB_DARK)
    s.box(qx + 130, ey, 400, 140, "Run access review", [
        "HVMC-AR-2026-Q4 → removals",
        "R2 re-review: 0 new findings",
        "Remediate exceptions",
    ], GOV_STROKE, "white", GOV_DARK, size=15, title_size=17)
    ex = qx + 580
    s.arrow([(qx + 530, ey + 70), (ex - 2, ey + 70)], color=GOV_STROKE)
    s.pill(ex, ey + 45, 120, 50, "End", NAVY, NAVY, "white", size=17)
    s.arrow([(qx, ey + 135), (qx, ey + 165), (ex + 60, ey + 165), (ex + 60, ey + 99)], color=AMB_STROKE)
    s.label(qx + 30, ey + 158, "No", color=AMB_DARK)

    # footer
    s.text(LX, H - 40, "Rules applied on both sides: dry run / before-state first · mover: remove old access before adding new · "
           "leaver: disable before removing groups, never delete (audit) · access only through SG-* groups.",
           size=14, color=GREY, italic=True)
    s.text(LX, H - 16, "Sources: semester_3 Week 7–8 tickets (Samba), Entra steps 04 / 05 / 05b / 06 / 08b, read-only Azure and Graph "
           "checks on 28 Nov 2026. The two systems are not synchronised; matching tickets keep them aligned.",
           size=14, color=GREY, italic=True)
    return s.render()


os.makedirs(OUT, exist_ok=True)
for name, fn in [("01_HVMC_Hybrid_IAM_Architecture", diagram1), ("04_HVMC_JML_Workflow_Hybrid", diagram4)]:
    with open(os.path.join(OUT, name + ".svg"), "w", encoding="utf-8") as f:
        f.write(fn())
    print("wrote", name)
