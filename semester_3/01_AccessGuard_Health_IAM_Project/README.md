# AccessGuard Health — Project Documents

Healthcare IAM project for Horizon Valley Medical Center (HVMC). Documents are grouped in three parts:
the weekly deliverables, the hands-on work in Microsoft Entra ID, and secrets management with Azure Key Vault.

## 01 — Weekly deliverables

| Week | Topic | Documents |
|---|---|---|
| 1 | IAM foundations and domain controller build | [Day 1 deliverable](./01_Weekly_Deliverables/Week01_IAM_Foundations_and_DC_Build/Week1_Day1_Healthcare_IAM_Deliverable.pdf) · [Day 2 deliverable](./01_Weekly_Deliverables/Week01_IAM_Foundations_and_DC_Build/Week1_Day2_Healthcare_IAM_Deliverable.pdf) · [Day 3 IAM core concepts and technology stack](./01_Weekly_Deliverables/Week01_IAM_Foundations_and_DC_Build/Week_1_Day3_IAM_Core_Concepts_Technology_Stack.pptx) · [Day 4](./01_Weekly_Deliverables/Week01_IAM_Foundations_and_DC_Build/Week1_Day4.pptx) · [VM domain controller build](./01_Weekly_Deliverables/Week01_IAM_Foundations_and_DC_Build/Week1_VM_Domain_Controller_Build_Healthcare_IAM.pdf) · [Samba AD provisioning output](./01_Weekly_Deliverables/Week01_IAM_Foundations_and_DC_Build/Week1_Samba_AD_Domain_Provision_Output.png) |
| 2 | Client workstation domain join | [Domain join](./01_Weekly_Deliverables/Week02_Client_Domain_Join/Week2_Client_Workstation_Domain_Join_Healthcare_IAM.pdf) |
| 3–4 | Course rubrics (see the [Semester 3 overview](../README.md#about-weeks-3-4-and-6)) | — |
| 5 | Security groups, RBAC, shared folders, password policy | [Security groups and RBAC](./01_Weekly_Deliverables/Week05_Groups_RBAC_Shares_Passwords/Week5_Security_Groups_RBAC_Healthcare_IAM.pdf) · [Department shared folders](./01_Weekly_Deliverables/Week05_Groups_RBAC_Shares_Passwords/Week5_Department_Shared_Folders_Healthcare_IAM.pdf) · [Password policy and planning](./01_Weekly_Deliverables/Week05_Groups_RBAC_Shares_Passwords/Week5_Password_Policy_and_Planning_Documents_Healthcare_IAM.pdf) · [User roster verification](./01_Weekly_Deliverables/Week05_Groups_RBAC_Shares_Passwords/Week5_User_Roster_Verification_Healthcare_IAM.pdf) |
| 6 | Course rubrics | — |
| 7 | Onboarding, transfer and termination | [Employee transfer](./01_Weekly_Deliverables/Week07_Onboarding_Transfer_Termination/Week7_Employee_Transfer_Healthcare_IAM.pdf) · Tickets [IAM-0001 onboarding](./01_Weekly_Deliverables/Week07_Onboarding_Transfer_Termination/Onboarding_Ticket_IAM-0001.pdf), [IAM-0002 transfer](./01_Weekly_Deliverables/Week07_Onboarding_Transfer_Termination/Transfer_Ticket_IAM-0002.pdf), [IAM-0003 termination](./01_Weekly_Deliverables/Week07_Onboarding_Transfer_Termination/Termination_Ticket_IAM-0003.pdf) |
| 8 | Contractor termination | [Contractor termination](./01_Weekly_Deliverables/Week08_Contractor_Termination/Week8_Contractor_Termination_Healthcare_IAM.pdf) |

## 02 — Entra ID hands-on operations

The same IAM programme carried out in a real Microsoft Entra ID tenant, step by step, with scripts, change tickets and evidence.
Start with the [main report](./02_Entra_ID_Hands_On_Operations/HVMC_IAM_Hands_On_Entra_Operations.pdf), then see the
[step index](./02_Entra_ID_Hands_On_Operations/README.md).

## 03 — Azure Key Vault

Moving the lab's secrets out of scripts into Azure Key Vault, with role-based access and least-privilege tests.
See [03_Azure_Key_Vault](./03_Azure_Key_Vault/README.md).

## Project walkthrough video

[HVMC_Azure_Project_MVP.mp4](./HVMC_Azure_Project_MVP.mp4) — a narrated 5-minute walkthrough of the Azure and Entra ID work, from start to finish:
network (VNet tiers, NSGs, Bastion), protected storage, least-privilege custom role, monitoring and incident response
(Log Analytics, alerts, Defender, Sentinel), identity (RBAC groups, hospital apps, JML automation), break-glass accounts,
Conditional Access and Azure Key Vault. Built from portal screenshots; tenant and subscription IDs, object IDs and email
addresses are blurred.

## Evidence video: all Azure and Entra ID screenshots

[HVMC_Azure_Evidence_Screenshots.mp4](./HVMC_Azure_Evidence_Screenshots.mp4) — 16½ minutes, 228 real portal and CLI screenshots
in date order (22 Sep – 19 Nov 2026), grouped into 21 dated chapters: protected storage, users and MFA, custom role, access tests,
VNet, load balancer and NSGs, Bastion, enterprise apps, the security operations lab (logging, alerts, Defender, Sentinel,
incident response), break-glass and tenant hardening, lifecycle automation, MFA support ticket, Key Vault and the reader test,
Entra ID P2 trial and licences, and Conditional Access. No narration — pause on any screenshot. Tenant and subscription IDs,
object IDs and email addresses are blurred.
