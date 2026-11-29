"""Generate diagrams 2 (on-prem architecture), 3 (cloud as-built),
5 (Kerberos vs Entra sign-in) and 6 (monitoring & incident response)."""
import os
import sys
from svglib import (SVG, NAVY, GREY, ONP_STROKE, ONP_FILL, ONP_DARK, CLD_STROKE, CLD_FILL, CLD_DARK,
                    GOV_STROKE, GOV_FILL, GOV_DARK, AMB_STROKE, AMB_FILL, AMB_DARK, RED_STROKE, RED_FILL, RED_DARK)

OUT = sys.argv[1] if len(sys.argv) > 1 else "."
B = "bold"


# =====================================================================================
# Diagram 2 - On-premises architecture (Samba AD)
# =====================================================================================
def diagram2():
    s = SVG(2000, 1210)
    s.text(1000, 56, "AccessGuard Health — On-Premises Architecture (Samba AD, as-built)", size=33, color=NAVY, weight=B, anchor="middle")
    s.text(1000, 94, "Single-site Samba 4.19 Active Directory domain HVMC.LAN on a VirtualBox host-only network · 192.168.56.0/24",
           size=18, color=GREY, anchor="middle")

    # admin
    s.box(70, 128, 560, 96, "Administrator — macOS Terminal", [
        "SSH 22/tcp → samba-tool · ufw · fail2ban",
        "On the lab subnet (192.168.56.1)",
    ], GOV_STROKE, GOV_FILL, GOV_DARK, size=14, title_size=17)
    s.arrow([(350, 224), (350, 330)], color=GOV_STROKE)
    s.label(350, 300, "manage", color=GOV_DARK)

    # container
    s.rect(40, 250, 1920, 905, ONP_STROKE, "#FAFDFB", rx=16, sw=2.5, dash="10 6")
    s.text(64, 288, "On-premises lab · domain HVMC.LAN · realm HVMC.LAN", size=20, color=ONP_DARK, weight=B)

    # DC
    s.box(70, 330, 560, 380, "hvmc-dc01 · 192.168.56.10", [
        ("Samba 4.19 AD DC · Ubuntu Server 24.04.5", {"color": GREY}),
        "",
        ("Directory services", {"weight": B, "color": ONP_DARK}),
        "DNS (internal) · Kerberos KDC",
        "LDAP 389 · LDAPS 636 · SMB 445 (signing req.)",
        ("Host security", {"weight": B, "color": ONP_DARK}),
        "UFW default deny — 6 ports from lab subnet only",
        "fail2ban sshd jail (bans repeated failures)",
        ("Domain password policy", {"weight": B, "color": ONP_DARK}),
        "12+ chars · 90-day max age · lockout after 5",
    ], ONP_STROKE, ONP_FILL, ONP_DARK, size=15)

    # OUs
    s.box(670, 330, 560, 175, "Directory — OU structure", [
        "OU=Users → one OU per department:",
        "Doctors · Nursing · Pharmacy · Laboratory · HR",
        "Finance · IT · Security · Reception · Contractors",
        ("33 user accounts (Week 5 roster)", {"weight": B, "color": ONP_DARK}),
    ], ONP_STROKE, ONP_FILL, ONP_DARK, size=15)

    # groups
    s.box(670, 535, 560, 175, "RBAC security groups (10)", [
        ("Naming: SG-<Dept>-<App>-<Access>", {"color": GREY}),
        "SG-Doctors-EHR-RW · SG-Nursing-EHR-RW",
        "SG-Pharmacy-PharmacySystem-RW · SG-Lab-LIS-RW",
        "SG-IT-ITAdmin-Admin · SG-Contractors-VPN-Read",
    ], ONP_STROKE, ONP_FILL, ONP_DARK, size=15)
    s.arrow([(950, 505), (950, 535)], color=ONP_STROKE)
    s.label(950, 528, "membership", color=ONP_DARK)

    # shares
    s.box(1270, 330, 650, 380, "SMB file shares  (/srv/shares, hosted on hvmc-dc01)", [
        "EHR · Payroll · PharmacySystem · LIS · HRPortal",
        "FinanceERP · ITAdmin · Scheduling · SecurityPortal · VPN",
        "",
        ("Access only through SG-* group + POSIX ACL", {"weight": B, "color": ONP_DARK}),
        "Samba share 'valid users' + folder ACL (two layers)",
        "",
        ("Tested on the EHR share:", {"weight": B, "color": ONP_DARK}),
        "sarah.chen (Doctors) → allowed",
        "brian.adeyemi (Finance) → ACCESS_DENIED",
    ], ONP_STROKE, ONP_FILL, ONP_DARK, size=15, title_size=16)
    s.arrow([(1230, 620), (1270, 620)], color=ONP_STROKE)
    s.label(1250, 606, "ACL", color=ONP_DARK)

    # client
    s.box(70, 760, 560, 150, "hvmc-client01 · 192.168.56.11", [
        ("Ubuntu Server 24.04.5 · domain member", {"color": GREY}),
        "Kerberos logon (kinit / klist)",
        "Share access tests with smbclient",
    ], ONP_STROKE, ONP_FILL, ONP_DARK, size=15)
    s.arrow([(350, 760), (350, 712)], color=ONP_STROKE)
    s.label(350, 742, "Kerberos 88 · LDAP 389/636 · DNS 53", color=ONP_DARK, size=12)

    # NAT
    s.box(670, 760, 560, 150, "VirtualBox NAT (Adapter 1 on each VM)", [
        "VM 10.0.2.15 → gateway → internet",
        "Outbound only (apt updates, DNS forwarding)",
        "Carries no authentication or file traffic",
    ], AMB_STROKE, AMB_FILL, AMB_DARK, size=14, title_size=16)

    # switch bar
    s.rect(70, 955, 1850, 70, CLD_STROKE, CLD_FILL, rx=35)
    s.text(995, 986, "VirtualBox host-only virtual switch — centre of the star · 192.168.56.0/24", size=17, color=CLD_DARK, weight=B, anchor="middle")
    s.text(995, 1010, "Mac host adapter .1 · no route in from the internet", size=14, color=CLD_DARK, anchor="middle")
    s.arrow([(350, 910), (350, 951)], color=ONP_STROKE, head=False)
    s.arrow([(950, 910), (950, 951)], color=AMB_STROKE, head=False)

    s.text(64, 1070, "Cloud note: Microsoft Entra ID and Azure are managed from the same Mac over HTTPS but are NOT connected to these "
           "VMs — no directory sync (see the cloud and hybrid diagrams).", size=14, color=GREY, italic=True)
    s.text(64, 1185, "Sources: semester_3 Week 1 (DC build), Week 2 (domain join), Week 5 (groups, shares, roster, password policy); "
           "network_security_1 evidence (UFW, fail2ban, nmap, Kerberos capture).", size=14, color=GREY, italic=True)
    return s.render()


# =====================================================================================
# Diagram 3 - Cloud as-built (Entra ID / Azure)
# =====================================================================================
def diagram3():
    s = SVG(2080, 1075)
    s.text(1040, 56, "AccessGuard Health — Microsoft Cloud Architecture (as-built)", size=33, color=NAVY, weight=B, anchor="middle")
    s.text(1040, 94, "Microsoft Entra ID tenant + Azure subscription · managed from the Mac over HTTPS (TLS 1.2+) · no on-prem sync",
           size=18, color=GREY, anchor="middle")

    # admin
    s.box(740, 122, 600, 92, "Administrator — Mac browser · Microsoft Graph · az CLI", [
        "Dry run first → apply after review → evidence",
        "Change / ticket numbers (HVMC-IAM-CHG-*, JML-*)",
    ], GOV_STROKE, GOV_FILL, GOV_DARK, size=14, title_size=16, center=True)
    s.arrow([(1040, 214), (1040, 250)], color=GOV_STROKE)

    # Entra container
    ex, ey, ew, eh = 40, 260, 1020, 730
    s.rect(ex, ey, ew, eh, CLD_STROKE, "#FAFDFD", rx=16, sw=2.5, dash="10 6")
    s.text(ex + 24, ey + 36, "Microsoft Entra ID tenant (identity plane)", size=20, color=CLD_DARK, weight=B)

    s.box(70, 320, 465, 175, "Users & RBAC groups", [
        "Cloud user accounts (32-account roster)",
        "SG-<Dept>-<App>-<Access> groups (RBAC v2)",
        "Identity hygiene: dept, title, manager, empID",
        ("CHG-101 · CHG-102", {"color": GREY}),
    ], CLD_STROKE, CLD_FILL, CLD_DARK, size=14)
    s.box(565, 320, 465, 175, "Enterprise applications", [
        "10 hospital apps with app roles",
        "Access assigned from the SG-* groups",
        "SAML SSO (IAM Implementation — in progress)",
        ("CHG-103", {"color": GREY}),
    ], CLD_STROKE, CLD_FILL, CLD_DARK, size=14)
    s.box(70, 515, 465, 190, "Sign-in security", [
        "MFA (Authenticator)",
        "Conditional Access: 13 policies designed,",
        "   deployment in progress (report-only)",
        "Named location · exclusion group",
        "Break-glass ×2 · least-priv help-desk admin",
        ("CHG-106/107/111", {"color": GREY}),
    ], CLD_STROKE, CLD_FILL, CLD_DARK, size=14)
    s.box(565, 515, 465, 190, "Lifecycle & governance", [
        "JML 201–206 (joiner / mover / leaver)",
        "Automated lifecycle from an HR feed (CSV)",
        "Quarterly access review HVMC-AR-2026-Q4 (+R2)",
        "User Access Matrix v2 (32/32 match)",
        ("JML-204–206 · CHG-110", {"color": GREY}),
    ], CLD_STROKE, CLD_FILL, CLD_DARK, size=14)
    s.box(70, 725, 960, 115, "Non-human identities", [
        "Service principal 'HVMC Lab Results Sync' — certificate credential, least-privilege Graph permission (CHG-108)",
        "GitHub Actions workload identity — federated credential, no stored secret · credential clean-up (CHG-109)",
    ], CLD_STROKE, CLD_FILL, CLD_DARK, size=14, title_size=16)
    s.box(70, 860, 960, 115, "Identity resilience", [
        "Break-glass + exclusion group · consent controls · app-permission audit",
        "Compromised-account drill · Maester posture report (two fixes applied)",
    ], CLD_STROKE, CLD_FILL, CLD_DARK, size=14, title_size=16)

    # Azure container
    ax, ay, aw, ah = 1090, 260, 950, 730
    s.rect(ax, ay, aw, ah, CLD_STROKE, "#F7FAFE", rx=16, sw=2.5, dash="10 6")
    s.text(ax + 24, ay + 36, "Azure subscription (resource plane · East US)", size=20, color=CLD_DARK, weight=B)
    s.text(ax + 24, ay + 62, "Resource group HVMC-CloudSecurity-RG", size=14, color=GREY)

    s.box(1120, 330, 890, 120, "Protected resources", [
        "Storage hvmcehrstorage — EHR blobs, ABAC blob index tags (Department)",
        "Key Vault hvmc-accessguard-kv — secrets, RBAC data-plane access",
    ], CLD_STROKE, CLD_FILL, CLD_DARK, size=14, title_size=16)
    s.box(1120, 465, 890, 120, "Access control (Azure RBAC)", [
        "Custom role HVMC-Nurse-EHR-ReadOnly (JSON) — least privilege",
        "ABAC condition: read allowed only where blob tag Department = Nursing",
    ], CLD_STROKE, CLD_FILL, CLD_DARK, size=14, title_size=16)
    s.box(1120, 600, 890, 120, "Network", [
        "Virtual network + subnets · NSGs (deny-by-default inbound)",
        "No public ingress to the data store",
    ], CLD_STROKE, CLD_FILL, CLD_DARK, size=14, title_size=16)
    s.box(1120, 735, 890, 240, "Security monitoring & governance", [
        ("Log Analytics workspace", {"weight": B, "color": CLD_DARK}),
        "   collects activity, sign-in and resource logs",
        ("Microsoft Sentinel (SIEM)", {"weight": B, "color": CLD_DARK}),
        "   analytics rules · 16 incidents",
        ("Microsoft Defender for Cloud", {"weight": B, "color": CLD_DARK}),
        "   posture + recommendations",
        ("Azure Policy", {"weight": B, "color": CLD_DARK}),
        "   HVMC-Guardrails (5 Deny) · HVMC-Mandatory-Tags",
    ], CLD_STROKE, CLD_FILL, CLD_DARK, size=14)

    # entra -> azure token
    s.arrow([(1060, 560), (1090, 560)], color=NAVY, sw=3)
    s.label(1075, 544, "token", color=NAVY, size=12)
    s.text(40, 1040, "Sources: semester_3 Entra steps 01–11, Azure Key Vault; cloud_security_1 IAM Implementation; "
           "read-only Azure and Microsoft Graph checks (Sentinel, Defender, Policy, RBAC).", size=14, color=GREY, italic=True)
    return s.render()


# =====================================================================================
# Diagram 5 - Kerberos vs Entra sign-in
# =====================================================================================
def diagram5():
    s = SVG(2000, 1085)
    s.text(1000, 56, "AccessGuard Health — Sign-In Flows Compared", size=33, color=NAVY, weight=B, anchor="middle")
    s.text(1000, 94, "On-premises Kerberos logon (Samba AD) vs cloud sign-in (Microsoft Entra ID) — both prove identity, then issue a time-limited token",
           size=17, color=GREY, anchor="middle")

    def flow(cx, title, subtitle, steps, stroke, fill, dark, y0=190, bw=620, bh=62, gap=78):
        s.text(cx, y0 - 24, title, size=22, color=dark, weight=B, anchor="middle")
        s.text(cx, y0 - 2, subtitle, size=14, color=GREY, anchor="middle")
        x = cx - bw / 2
        y = y0 + 16
        for i, (label, detail) in enumerate(steps):
            s.rect(x, y, bw, bh, stroke, fill)
            s.text(x + 16, y + 26, f"{i+1}. {label}", size=15, color=dark, weight=B)
            s.text(x + 16, y + 48, detail, size=13, color="#222")
            if i < len(steps) - 1:
                s.arrow([(cx, y + bh), (cx, y + gap)], color=stroke, sw=2.5)
            y += gap
        return y

    kerb = [
        ("kinit on hvmc-client01", "user requests a ticket-granting ticket (TGT)"),
        ("AS-REQ → KDC", "no pre-authentication data yet"),
        ("KRB-ERROR ← KDC", "pre-authentication required (captured)"),
        ("AS-REQ (with pre-auth) → KDC", "encrypted timestamp proves the password"),
        ("AS-REP ← KDC", "TGT issued (krbtgt), time-limited"),
        ("TGS-REQ → KDC", "request a service ticket for SMB (cifs)"),
        ("Service ticket ← KDC", "presented to hvmc-dc01 SMB share"),
        ("Access EHR share", "share ACL + SG-* group checked"),
    ]
    ent = [
        ("Open enterprise app (SP)", "e.g. a hospital clinical application"),
        ("Redirect to Entra ID (IdP)", "SAML / OIDC authentication request"),
        ("Password authentication", "cloud account credential"),
        ("MFA challenge", "Microsoft Authenticator (second factor)"),
        ("Conditional Access check", "user / device / location / risk (P1/P2)"),
        ("Token issued", "SAML assertion or OAuth/OIDC token, time-limited"),
        ("App validates token", "role / group claims → access granted"),
    ]
    ly = flow(560, "On-premises — Kerberos", "hvmc-client01 → Samba KDC on hvmc-dc01", kerb, ONP_STROKE, ONP_FILL, ONP_DARK)
    ry = flow(1440, "Cloud — Microsoft Entra ID", "user → enterprise app → Entra tenant", ent, CLD_STROKE, CLD_FILL, CLD_DARK)

    # comparison strip
    cy = max(ly, ry) + 20
    s.rect(70, cy, 1860, 150, NAVY, "#F2F5F9", rx=14, sw=2)
    s.text(1000, cy + 32, "Same idea, different technology", size=18, color=NAVY, weight=B, anchor="middle")
    rows = [
        "Authority:  Kerberos KDC (on hvmc-dc01)          ≈   Microsoft Entra ID tenant",
        "Proof:  encrypted pre-auth timestamp (+ password)   ≈   password + MFA + Conditional Access",
        "Credential issued:  Kerberos ticket (TGT / service)   ≈   SAML assertion / OAuth token",
        "Reach:  host-only lab, no internet route             vs   internet-facing, policy-controlled",
    ]
    s.lines(150, cy + 62, [(r, {"color": "#222"}) for r in rows], size=15, gap=22)

    s.text(70, 1055, "Sources: network_security_1 evidence (06_kerberos_capture: AS-REQ → KRB-ERROR → AS-REQ → AS-REP for "
           "sarah.chen@HVMC.LAN); semester_3 Entra steps 03/06/10 and cloud_security_1 IAM Implementation.", size=14, color=GREY, italic=True)
    return s.render()


# =====================================================================================
# Diagram 6 - Monitoring and incident response
# =====================================================================================
def diagram6():
    s = SVG(2120, 1180)
    s.text(1060, 56, "AccessGuard Health — Monitoring & Incident Response (hybrid)", size=33, color=NAVY, weight=B, anchor="middle")
    s.text(1060, 94, "Log sources → collection & detection → response, across the on-premises lab and the Microsoft cloud",
           size=18, color=GREY, anchor="middle")

    # column headers
    s.text(300, 150, "1 · Log sources", size=19, color=NAVY, weight=B, anchor="middle")
    s.text(820, 150, "2 · Collection & detection", size=19, color=NAVY, weight=B, anchor="middle")
    s.text(1680, 150, "3 · Incident response", size=19, color=NAVY, weight=B, anchor="middle")

    # on-prem sources
    s.box(60, 180, 480, 215, "On-premises (hvmc-dc01)", [
        "sshd journal (auth failures)",
        "UFW firewall logs",
        "fail2ban sshd jail",
        "Samba authentication log",
    ], ONP_STROKE, ONP_FILL, ONP_DARK, size=15, title_size=17)
    # cloud sources
    s.box(60, 415, 480, 235, "Microsoft cloud", [
        "Entra ID sign-in logs",
        "Entra ID audit logs",
        "Azure Activity log",
        "NSG flow logs",
        "Microsoft Defender signals",
    ], CLD_STROKE, CLD_FILL, CLD_DARK, size=15, title_size=17)

    # detection - on-prem
    s.box(600, 180, 450, 215, "Host-based (on-prem)", [
        ("fail2ban", {"weight": B, "color": ONP_DARK}),
        "reads the SSH journal, matches",
        "repeated failures (detection)",
        "then bans the source with nftables",
        "(prevention) — IDS + IPS in one",
    ], ONP_STROKE, ONP_FILL, ONP_DARK, size=14, title_size=17)
    # detection - cloud SIEM
    s.box(600, 415, 450, 235, "Cloud SIEM (Azure)", [
        ("Log Analytics workspace", {"weight": B, "color": CLD_DARK}),
        "   central log collection",
        ("Microsoft Sentinel", {"weight": B, "color": CLD_DARK}),
        "   analytics rules → 16 incidents",
        ("Defender for Cloud", {"weight": B, "color": CLD_DARK}),
        "   posture + recommendations",
    ], CLD_STROKE, CLD_FILL, CLD_DARK, size=14, title_size=17)

    s.arrow([(540, 287), (600, 287)], color=ONP_STROKE)
    s.arrow([(540, 520), (600, 520)], color=CLD_STROKE)

    # IR flow (vertical stack on the right)
    irx, irw, irh, g = 1360, 640, 92, 112
    steps = [
        ("Detect", "fail2ban ban raised / Sentinel analytics rule fires; alert prioritised", ONP_DARK),
        ("Contain", "block the source IP (fail2ban nftables); UFW already limits SSH to the lab subnet", ONP_DARK),
        ("Eradicate", "confirm no successful login in the window; account does not exist / is disabled", ONP_DARK),
        ("Recover", "lift the temporary ban after bantime; restore normal access", ONP_DARK),
        ("Lessons learned", "prefer key-based SSH; repeated DC failures = HIGH priority; keep time-boxed blocking", ONP_DARK),
    ]
    y = 180
    for i, (t, d, dark) in enumerate(steps):
        s.rect(irx, y, irw, irh, NAVY, "#F2F5F9")
        s.text(irx + 18, y + 34, f"{i+1}. {t}", size=17, color=NAVY, weight=B)
        s.text(irx + 18, y + 62, d, size=13.5, color="#222")
        if i < len(steps) - 1:
            s.arrow([(irx + irw / 2, y + irh), (irx + irw / 2, y + g)], color=NAVY, sw=2.5)
        y += g
    # feed detection -> IR
    s.arrow([(1050, 300), (1200, 300), (1200, 226), (1356, 226)], color=ONP_STROKE)
    s.arrow([(1050, 520), (1232, 520), (1232, 252), (1356, 252)], color=CLD_STROKE)

    # worked example callout
    s.rect(60, 700, 990, 230, RED_STROKE, RED_FILL, rx=14, sw=2)
    s.text(84, 736, "Worked example — real controlled SSH brute-force test", size=18, color=RED_DARK, weight=B)
    s.lines(84, 772, [
        "Source: hvmc-client01 (192.168.56.11) → target hvmc-dc01, user 'itbadlogin' (does not exist).",
        "Detect: four failed logins within four seconds; fail2ban matched each one.",
        "Contain: fail2ban banned 192.168.56.11 one second after the last failure (nftables).",
        "Eradicate / verify: no 'Accepted' login in the window — no compromise.",
        "Evidence: 07_ssh_auth_failures, 03_fail2ban_log, 07_fail2ban_ban, 07_no_accepted_logins.",
    ], size=14.5, gap=29)

    s.text(60, 1000, "On-prem detection and response are host-based (fail2ban + UFW on the DC); the cloud side adds a SIEM "
           "(Log Analytics + Sentinel) and Defender for the Entra/Azure estate.", size=14, color=GREY, italic=True)
    s.text(60, 1150, "Sources: network_security_1 evidence and incident report (criteria 6–7); read-only Azure checks "
           "(Log Analytics, Sentinel 16 incidents, Defender).", size=14, color=GREY, italic=True)
    return s.render()


os.makedirs(OUT, exist_ok=True)
for name, fn in [("02_HVMC_OnPrem_Architecture", diagram2),
                 ("03_HVMC_Cloud_Architecture", diagram3),
                 ("05_HVMC_Kerberos_vs_Entra_SignIn", diagram5),
                 ("06_HVMC_Monitoring_Incident_Response", diagram6)]:
    with open(os.path.join(OUT, name + ".svg"), "w", encoding="utf-8") as f:
        f.write(fn())
    print("wrote", name)
