# AccessGuard Health — Architecture and Workflow Diagrams

My project has two parts:

- an **on-premises lab**: a Samba 4.19 AD domain controller (`hvmc-dc01`, domain `HVMC.LAN`) with a domain-joined client
- a **Microsoft cloud** part: a Microsoft Entra ID tenant and an Azure subscription

The two directories are **not synchronised**. The same joiner / mover / leaver (JML) process is applied to both, and
matching tickets keep them aligned (for example IAM-0002 on-premises and HVMC-JML-202 in Entra ID are the same
transfer).

| # | Diagram | Files | Shows |
|---|---|---|---|
| 1 | Hybrid IAM architecture (as-built) | [PNG](./01_HVMC_Hybrid_IAM_Architecture.png) · [SVG](./01_HVMC_Hybrid_IAM_Architecture.svg) | Both environments side by side, the IAM process that manages them, and the "no sync" boundary |
| 2 | On-premises architecture (Samba AD) | [PNG](./02_HVMC_OnPrem_Architecture.png) · [SVG](./02_HVMC_OnPrem_Architecture.svg) | The Samba AD lab in detail: DC services, OU structure, the 10 RBAC groups, SMB shares and the EHR access test, client, NAT, host-only switch |
| 3 | Cloud architecture (Entra ID / Azure) | [PNG](./03_HVMC_Cloud_Architecture.png) · [SVG](./03_HVMC_Cloud_Architecture.svg) | The Entra ID identity plane and the Azure resource plane, with the access-token link between them |
| 4 | Joiner / mover / leaver workflow | [PNG](./04_HVMC_JML_Workflow_Hybrid.png) · [SVG](./04_HVMC_JML_Workflow_Hybrid.svg) | One JML process in swimlanes: Samba AD, Entra ID, Azure RBAC, sign-in controls, evidence and review |
| 5 | Kerberos vs Entra sign-in | [PNG](./05_HVMC_Kerberos_vs_Entra_SignIn.png) · [SVG](./05_HVMC_Kerberos_vs_Entra_SignIn.svg) | The on-prem Kerberos logon flow and the cloud Entra sign-in flow side by side, with a technology comparison |
| 6 | Monitoring and incident response | [PNG](./06_HVMC_Monitoring_Incident_Response.png) · [SVG](./06_HVMC_Monitoring_Incident_Response.svg) | Log sources → collection and detection → the incident-response flow, on-prem and cloud, with the real SSH incident |

Status: as-built on 28 Nov 2026, from the project evidence in this repository and read-only Azure and Microsoft Graph
checks. The load balancer, NAT gateway and Azure Bastion from the original design were removed (31 Oct / 5 Nov 2026)
and are not shown. The original target design is still in [design_1](../design_1/).

---

## 1. Hybrid IAM architecture

![AccessGuard Health hybrid IAM architecture](./01_HVMC_Hybrid_IAM_Architecture.png)

<details>
<summary>Mermaid version (renders on GitHub)</summary>

```mermaid
flowchart TB
  HR[/"HR / managers<br/>HR feed (CSV) · access requests"/]
  ADMIN["IAM analyst / IT admin<br/>tickets · RBAC matrix · User Access Matrix v2 · access reviews"]
  HR --> ADMIN

  subgraph ONPREM["On-premises lab · HVMC.LAN · host-only 192.168.56.0/24"]
    DC["hvmc-dc01 · 192.168.56.10<br/>Samba 4.19 AD DC (Ubuntu 24.04.5)<br/>DNS · Kerberos · LDAP · SMB<br/>department OUs · 10 SG-* groups"]
    SH["SMB shares<br/>EHR · Payroll · PharmacySystem · VPN · ITAdmin"]
    CL["hvmc-client01<br/>domain member"]
    CL -- "Kerberos · LDAP" --> DC
    CL -- "SMB (share ACLs)" --> SH
  end

  subgraph CLOUD["Microsoft cloud"]
    ENTRA["Microsoft Entra ID<br/>users · SG-* groups · 10 enterprise apps<br/>Conditional Access: 2 deployed, report-only<br/>break-glass · help-desk admin · Lab Results Sync"]
    AZ["Azure subscription<br/>VNet + NSGs · hvmcehrstorage · hvmc-accessguard-kv<br/>Log Analytics · Sentinel · Defender · Azure Policy"]
    ENTRA -- "access token → Azure RBAC" --> AZ
  end

  ADMIN -- "samba-tool over SSH" --> DC
  ADMIN -- "Graph · PowerShell · portal" --> ENTRA
  DC -. "NO SYNC: same JML process applied to both<br/>IAM-0002 ↔ JML-202 · IAM-0003 ↔ JML-203" .- ENTRA
```

</details>

---

## 2. On-premises architecture (Samba AD)

A focused view of the on-premises half: the Samba 4.19 domain controller and its services, the department OU
structure, the ten `SG-*` RBAC groups, the SMB file shares (access only through group membership and POSIX ACL,
with the tested EHR allow/deny), the domain-joined client, the outbound-only NAT adapter, and the VirtualBox
host-only switch at the centre of the star.

![AccessGuard Health on-premises architecture](./02_HVMC_OnPrem_Architecture.png)

---

## 3. Cloud architecture (Entra ID / Azure)

The Microsoft cloud half as built: the Entra ID identity plane (users and RBAC groups, enterprise apps, sign-in
security, lifecycle and governance, non-human identities, identity resilience) and the Azure resource plane
(protected storage and Key Vault, custom RBAC role with an ABAC condition, network, and security monitoring with
Log Analytics, Sentinel, Defender and Azure Policy), linked by the access token Entra issues for Azure RBAC.

![AccessGuard Health cloud architecture](./03_HVMC_Cloud_Architecture.png)

---

## 4. Joiner / mover / leaver workflow

![AccessGuard Health joiner / mover / leaver workflow](./04_HVMC_JML_Workflow_Hybrid.png)

<details>
<summary>Mermaid version (renders on GitHub)</summary>

```mermaid
flowchart TB
  S([Start]) --> E[/"Identity event<br/>HR feed CSV row or manager request"/]
  E --> R["Look up role in RBAC matrix<br/>department + job → SG-* groups"]
  R --> T{Event type?}

  subgraph SAMBA["On-premises · Samba AD (HVMC.LAN)"]
    J1["IAM-0001 Joiner · Emma Walsh<br/>samba-tool user create → OU=Nursing<br/>add SG-Nursing-EHR-RW<br/>test: EHR allowed · Payroll refused"]
    M1["IAM-0002 Mover · Noah Fischer<br/>remove SG-Nursing-EHR-RW FIRST<br/>add SG-Pharmacy-PharmacySystem-RW · move OU<br/>test: EHR write refused, read allowed"]
    L1["IAM-0003 Leaver · Carlos Diaz<br/>disable FIRST (512 → 514)<br/>remove SG-Contractors-VPN-Read<br/>test: sign-in refused"]
  end

  subgraph ENTRA["Cloud · Microsoft Entra ID"]
    J2["HVMC-JML-201 Joiner · Olivia Bennett<br/>create user · forced password change<br/>add department SG-* groups"]
    M2["HVMC-JML-202 Mover · Noah Fischer<br/>remove old groups FIRST, then add new"]
    L2["HVMC-JML-203 Leaver · Carlos Diaz<br/>disable sign-in · revoke sessions<br/>remove all SG-* groups"]
  end

  T -- Joiner --> J1 --> J2
  T -- Mover --> M1 --> M2
  T -- Leaver --> L1 --> L2

  RBAC["Azure RBAC on groups<br/>e.g. SG-IT-KeyVault-Admin → Key Vault Administrator"]
  CA["Sign-in controls<br/>MFA + Conditional Access (2 deployed, report-only)<br/>on-prem: password policy + lockout after 5"]
  J2 --> RBAC
  M2 --> RBAC
  L2 --> RBAC
  RBAC --> CA

  CA --> C["Close the ticket<br/>evidence · User Access Matrix v2 (32/32)"]
  C --> D["Daily leaver check<br/>Invoke-HvmcLeaverCheck.ps1"]
  D --> Q{Quarterly access<br/>review due?}
  Q -- Yes --> AR["Access review HVMC-AR-2026-Q4<br/>R2: 0 new findings · remediate"] --> F([End])
  Q -- No --> F
```

</details>

### Rules applied on both sides

- Dry run or before-state first, then the change, then an after-test, then evidence.
- Mover: remove the old role's access **before** adding the new role's access (no moment with both).
- Leaver: disable the account **before** removing groups; never delete (keep the record for audit).
- Access comes only from `SG-*` group membership, never from direct per-user grants.

Note: the joiner examples are two different people. IAM-0001 (Emma Walsh) was done on-premises only, and
HVMC-JML-201 (Olivia Bennett) in Entra ID only. The mover and leaver tickets are the same people in both systems.

---

## 5. Kerberos vs Entra sign-in

The two sign-in flows side by side. On-premises, `hvmc-client01` gets a Kerberos ticket from the Samba KDC
(`AS-REQ → KRB-ERROR → AS-REQ with pre-auth → AS-REP`, then a service ticket for the SMB share) — the exact
sequence captured in the `network_security_1` evidence. In the cloud, a user opens an enterprise app, is redirected
to Entra ID, authenticates with a password and MFA, passes a Conditional Access check, and receives a time-limited
SAML/OAuth token. The comparison strip maps one to the other: KDC ≈ Entra, pre-auth ≈ MFA + Conditional Access,
ticket ≈ token.

![AccessGuard Health Kerberos vs Entra sign-in](./05_HVMC_Kerberos_vs_Entra_SignIn.png)

---

## 6. Monitoring and incident response

Log sources flow into collection and detection, then into the incident-response process. On-premises, `fail2ban`
reads the SSH journal and bans a source with nftables (detection and prevention in one); in the cloud, Log
Analytics feeds Microsoft Sentinel and Defender for Cloud. Both feed a Detect → Contain → Eradicate → Recover →
Lessons-learned flow, illustrated with the real controlled SSH brute-force test from the lab.

![AccessGuard Health monitoring and incident response](./06_HVMC_Monitoring_Incident_Response.png)

## Sources

- On-premises: [semester_3 weekly deliverables](../semester_3/01_AccessGuard_Health_IAM_Project/01_Weekly_Deliverables/) (Weeks 1, 2, 5, 7, 8)
- Entra ID: [Entra ID hands-on operations](../semester_3/01_AccessGuard_Health_IAM_Project/02_Entra_ID_Hands_On_Operations/) (steps 02–08b)
- Azure: [cloud_security_1](../cloud_security_1/) and the Key Vault work in [learning](../learning/)
