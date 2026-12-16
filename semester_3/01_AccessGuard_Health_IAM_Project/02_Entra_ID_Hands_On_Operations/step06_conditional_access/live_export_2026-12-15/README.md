# Conditional Access - live policy export (15 Dec 2026)

Exported read-only from the HVMC lab tenant with Microsoft Graph (`GET /v1.0/identity/conditionalAccess/policies`)
on 15 Dec 2026, the day before the Entra ID P2 trial ended. One file per policy, unchanged.
These are the **as-built** settings and supersede the original design files in [`../policies/`](../policies/).
Results are documented in [the validation report v2.0](../AccessGuard_Health_Conditional_Access_Policy_Validation_2026-12-15.pdf).

| Policy | State | Policy ID |
|---|---|---|
| CA001-Global-AllApps-BlockLegacyAuthentication | enabledForReportingButNotEnforced | `130d549c-e839-4687-97f7-3ce020b9ce17` |
| CA002-Admins-AllApps-RequirePhishingResistantMFA | enabledForReportingButNotEnforced | `385cd854-b652-400f-b3f6-020354692ec2` |
| CA003-Global-AllApps-RequireMFA | enabledForReportingButNotEnforced | `2a296746-af53-48a5-a179-ef2e2a16f92b` |
| CA004-Global-AzureManagement-RequireMFA | enabledForReportingButNotEnforced | `a8804679-fc10-4ec6-9595-9ab677daa9fc` |
| CA005-Global-AllApps-SignInRiskMedHigh-RequireMFA | enabledForReportingButNotEnforced | `41f1ee9e-4f92-4185-803c-ffe1f6781302` |
| CA006-Guests-AllApps-RequireMFA | enabledForReportingButNotEnforced | `f5e43743-6bad-4da8-9a20-a08fd3fe38dd` |
| CA007-Global-SecurityInfoRegistration-RequireMFA | enabledForReportingButNotEnforced | `98da7707-d3f7-469a-8a4d-de9bcd462dbc` |
| CA008-Contractors-AllApps-MFAEverySession | enabledForReportingButNotEnforced | `da928318-a6f5-4451-a7d9-5ee9dbae08be` |
| CA009-Global-AllApps-BlockOutsideAllowedCountries | enabledForReportingButNotEnforced | `4f4b2df0-dda2-40ea-81c7-c3b9739a1f64` |
| CA010-Global-AuthFlows-BlockDeviceCode | enabledForReportingButNotEnforced | `4277a51f-55bc-4ee8-97e0-b52ca1db3dc0` |
| CA011-Global-AllApps-BlockUnknownPlatforms | enabledForReportingButNotEnforced | `ed71d032-d588-4117-8faf-d690f5672d9b` |
| CA012-Global-AllApps-HighUserRisk-RequireMFAandPasswordChange | enabledForReportingButNotEnforced | `8985e7c5-949d-412f-a471-d1b9ccf17924` |

Object IDs used in the policies:

| ID | Object |
|---|---|
| `38ea65a6-c409-4447-b24b-c4d8daf24b95` | HVMC IAM Admin (user, lab-only lockout exclusion) |
| `a6c30d32-fd0b-4475-8aa4-134f36fa53fb` | SG-CA-Exclude-BreakGlass (group) |
| `f92a1335-7c94-4979-aad5-784c963a3bf6` / `7d8fa371-cc8d-48d8-a825-d5db71a6a255` | Contractor groups targeted by CA008 |
| `14c9bbf3-3686-4642-ae8c-9fae1e2d580e` | NL-Allowed-Countries-US (named location) |

Other IDs in the files are Microsoft built-in values (directory role templates, the Azure management app, the authentication strength). No tenant ID, domain or email address is included.
