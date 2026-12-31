# Azure Infrastructure Auditor (WPF)

![Version](https://img.shields.io/badge/version-1.1.0-0078D4?style=flat-square)
![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20%7C%207%2B-5391FE?style=flat-square&logo=powershell&logoColor=white)
![Platform](https://img.shields.io/badge/platform-Windows%20(WPF)-0B1F3A?style=flat-square&logo=windows&logoColor=white)
![Security Posture](https://img.shields.io/badge/posture-Read--Only-0E7A0D?style=flat-square)

**Version:** `1.1.0` &nbsp;|&nbsp; **Release Date:** `2026-12-31` &nbsp;|&nbsp; **Platform:** Windows PowerShell 5.1 &amp; PowerShell 7+ (WPF) &nbsp;|&nbsp; **Posture:** Read-Only / Least-Privilege

---

## Executive Summary

**Azure Infrastructure Auditor** (`Azure-InfraAuditor-GUI.ps1`) is a single-file, enterprise-grade, **strictly read-only** WPF desktop application that inventories Azure infrastructure across one or more subscriptions and flags security misconfigurations, governance drift, and wasted cloud spend — without making any changes in Azure.

### Included Auditors

| Auditor Module | What It Inventories &amp; Audits |
|----------------|----------------------------------|
| **Unused Resource Detector** | Unattached managed disks, unassociated public IPs, orphaned NICs, orphaned NSGs, stale/orphaned disk snapshots, empty resource groups, empty availability sets, load balancers with empty backend pools, orphaned Route Tables, unused NAT Gateways, empty App Service Plans, and deallocated VMs (with heuristic monthly cost estimates auto-converted to your currency). |
| **Azure VM Inventory** | VM sizes (with cached vCPU/RAM lookup), OS type &amp; image, power states (`running`/`stopped`/`deallocated`), zones/availability sets, OS &amp; data disks, unmanaged disks, encryption at host, private/public IPs, VNet/Subnet, NSG attachment, managed identity, boot diagnostics, tags, and hygiene findings. |
| **Azure RBAC Auditor** | Full role assignment export across subscriptions, privileged roles (`Owner`, `User Access Administrator`, `RBAC Administrator`, `Contributor`, etc.), high-privilege Service Principal/Managed Identity flags, custom roles with wildcard/key-listing/RBAC-write actions, direct user assignments at broad scopes, external B2B guests (`#EXT#`), orphaned identities, Classic Administrators, excessive Owner counts (&gt;3), missing `CanNotDelete` Resource Locks on prod resource groups, and missing FinOps tags (`Owner`, `Environment`, `CostCenter`). |
| **Public Exposure Auditor** | Full Public IP inventory (SKU, allocation, association, idle state, retiring Basic SKU), public-IP NICs missing NSGs, deep inbound NSG rule risk engine (handles ranges like `3380-3395`, wildcard `*`, `DestinationPortRanges` arrays, and **priority shadowing by higher-priority Deny rules**), effective exposure severity scaling, plus optional SQL Server, Key Vault, and App Service/Function App security checks (`HttpsOnly`, `MinTlsVersion`, `FtpsState`, `PublicNetworkAccess`). |
| **Storage Security Auditor** | HTTPS-only transfer, minimum TLS version (`< TLS1_2`), account blob public access, anonymous container checks (graceful fallback on data-plane 403/firewall), firewall `DefaultAction=Allow` &amp; wildcard IP rules, private endpoints, Shared Key access, cross-tenant replication, legacy GPv1 accounts, blob soft delete/versioning, SFTP/NFSv3, wildcard CORS (`*`), missing SAS expiration policy, and CMK encryption advisories. |

---

## Requirements &amp; Dependencies

| Component | Requirement |
|-----------|-------------|
| Operating System | Windows 10/11 or Windows Server (WPF GUI) |
| PowerShell | Windows PowerShell **5.1** or PowerShell **7+** (auto-relaunches in `-STA` mode if needed) |
| Required Module (live mode) | `Az.Accounts` |
| Core Audit Modules | `Az.Resources`, `Az.Compute`, `Az.Network`, `Az.Storage` (graceful per-module skip if missing) |
| **Optional Supplementary** | `Az.Sql`, `Az.KeyVault`, `Az.Websites`, `Az.ContainerRegistry`, `Az.CosmosDB`, `Az.Aks`, `ImportExcel` (for `.xlsx` export) |

Install the core Az modules directly from the **Overview** tab inside the app (**Install Core Az** / **Install Selected** buttons — runs asynchronously with `-Scope CurrentUser` and requires no admin rights), or manually from PowerShell:

```powershell
Install-Module Az.Accounts, Az.Resources, Az.Compute, Az.Network, Az.Storage -Scope CurrentUser
```

> If you click **Connect Azure** while `Az.Accounts` is missing, the tool offers to install the core Az modules for you directly. Note: Publisher/Authenticode verification is preserved (`-SkipPublisherCheck` is never used), and only an explicit allowlist of official `Az.*` modules can be installed.

### Least-Privilege Read-Only Azure RBAC
- **Minimum:** `Reader` on target subscriptions (covers inventory, unused resources, VMs, networking, RBAC assignments, and storage management-plane settings).
- **Optional:** `Storage Blob Data Reader` if you want anonymous container checks on storage accounts where data-plane access is restricted by RBAC.

---

## Security Architecture &amp; Controls

- **Zero Mutations:** Never calls `Remove-*`, `New-*`, `Update-*`, `Stop-*`, or `Set-AzStorage*` against Azure. Only `Set-AzContext -Scope Process` is used to switch subscription read scope inside the background worker.
- **No Credential / Secret Persistence:** `%APPDATA%\AzureInfraAuditor\settings.json` stores *only* non-sensitive UI preferences (output folder, snapshot age threshold, and auditor toggle checkboxes).
- **Execution Policy Respect:** STA relaunch preserves the host PowerShell execution policy instead of passing `-ExecutionPolicy Bypass`.
- **XSS Prevention:** All dynamic content in the HTML Executive Report is encoded with `[System.Net.WebUtility]::HtmlEncode`. Zero external CDNs or JavaScript are loaded.
- **CSV Formula-Injection Defense:** Cells beginning with `=`, `+`, `-`, `@`, tab, CR, or LF (except pure negative numbers) are neutralized with a leading single quote (`'`).
- **Review-Only Remediation Plan:** Generated `.ps1` script uses `[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = "High")]`, defaults strictly to **DRY-RUN**, and keeps destructive deletions (`Remove-AzDisk`, `Remove-AzPublicIpAddress`) commented out pending owner sign-off and CAB review.

---

## Quick Start &amp; CLI Parameters

```powershell
# Launch the WPF GUI normally
powershell.exe -STA -File .\Azure-InfraAuditor-GUI.ps1

# Launch offline with synthetic multi-subscription DEMO DATA and auto-run
powershell.exe -STA -File .\Azure-InfraAuditor-GUI.ps1 -DemoMode -AutoRun

# Target a specific tenant and custom snapshot age threshold
pwsh -STA -File .\Azure-InfraAuditor-GUI.ps1 -TenantId "contoso.onmicrosoft.com" -SnapshotAgeDays 60

# Run headless validation (XAML controls, worker runspace injection, security self-tests, demo build)
powershell.exe -STA -File .\Azure-InfraAuditor-GUI.ps1 -ValidateOnly
```

| Parameter | Description |
|-----------|-------------|
| `-OutputDirectory <path>` | Override folder for reports and logs (defaults to saved UI folder or `.\Reports`). |
| `-TenantId <guid\|domain>` | Optional Entra ID tenant GUID or verified domain for sign-in. |
| `-SubscriptionIds <id[]>` | Optional list of subscription IDs to pre-select in the picker. |
| `-ClientId <guid>` | Optional app registration client ID for certificate-based service principal auth. |
| `-CertificateThumbprint <hex>` | 40-character SHA-1 thumbprint paired with `-ClientId` and `-TenantId`. |
| `-SnapshotAgeDays <7..730>` | Age threshold in days for flagging old disk snapshots (default `90`). |
| `-CurrencyCode <code>` | Override display currency for cost estimates (e.g. `GBP`, `EUR`, `USD`, `CAD`, `AUD`). Auto-detected from Windows region by default. |
| `-FxRateOverride <double>` | Override the USD→selected currency FX multiplier (saved in preferences; also editable inline in the UI). |
| `-UseLivePricing` | Query the public Azure Retail Prices API (`prices.azure.com`) for Managed Disk rates during live scans (graceful fallback to heuristics). |
| `-MaskPii` | Enable salted SHA-256 PII masking for exported reports (`TenantId`, `SubscriptionId`, `PrincipalName`, `SignInName`, embedded emails). |
| `-ExceptionsFile <path>` | Optional JSON suppression file (see `exceptions.sample.json`) for accepted-risk findings with owner and expiry dates. |
| `-DemoMode` | Launches offline with synthetic multi-subscription Azure estate watermarked **DEMO DATA**. |
| `-AutoRun` | Combined with `-DemoMode`, executes the demo audit immediately after opening. |
| `-ValidateOnly` | Validates XAML, 107 named controls, 36 worker functions, encoders, currency, PII masking, exceptions, and demo exports, exiting with code `0`. |

---

## Hardened Exports

| Export | Output | Safety Controls |
|--------|--------|-----------------|
| **Export All Bundle** | `Azure-InfraAudit_ALL_YYYYMMDD_HHMMSS\` | One-click folder containing HTML, Markdown, 7 CSVs, JSON snapshot, and Remediation `.ps1` in your selected currency. |
| **HTML Executive Report** | `Azure-InfraAudit_YYYYMMDD_HHMMSS.html` | Self-contained, print CSS, zero external JS/CDNs, strict HTML encoding, Posture Score &amp; charts. |
| **Markdown Report** | `Azure-InfraAudit_YYYYMMDD_HHMMSS.md` | GitHub-Flavored Markdown (GitHub/ADO Wiki/Obsidian/VS Code friendly); pipe, newline &amp; HTML angle-bracket escaped. |
| **CSV Bundle (7 files)** | `Azure-InfraAudit_CSV_YYYYMMDD_HHMMSS\*.csv` | UTF-8 BOM (Excel friendly), OWASP formula-injection neutralization (`AllFindings`, `UnusedResources`, `VMInventory`, `RBACAssignments`, `PublicIPs`, `RiskyNSGRules`, `StorageSecurity`). |
| **Excel Workbook** | `Azure-InfraAudit_YYYYMMDD_HHMMSS.xlsx` | Optional styled multi-tab workbook via `ImportExcel` module (Summary, Findings, UnusedResources, VMInventory, RBAC, PublicIPs, RiskyNSGRules, StorageSecurity). |
| **JSON Snapshot** | `Azure-InfraAudit_YYYYMMDD_HHMMSS.json` | Structured snapshot for SIEM ingestion, BI dashboards, or drift comparison. |
| **Remediation Plan** | `Azure-InfraAudit_RemediationPlan_YYYYMMDD_HHMMSS.ps1` | Review-only dry-run script with `SupportsShouldProcess` and commented-out deletions. |

---

## Running Automated Tests

```powershell
Invoke-Pester .\tests\Auditor.Tests.ps1
```

Tests verify script parsing, `-ValidateOnly` execution, CSV formula-injection neutralization, HTML encoding, port-range parsing (`*`, ranges, arrays), Unused Resource detection, VM hygiene rules, RBAC privilege &amp; Owner-count detection, NSG effective exposure correlation, Storage Security auditing, Demo dataset integrity, HTML Executive Report generation, and dry-run remediation safety.

---

## Versioning &amp; Release Policy

This project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) (`MAJOR.MINOR.PATCH`). The authoritative version is kept synchronized across:

- [VERSION](VERSION)
- [CHANGELOG.md](CHANGELOG.md)
- `.NOTES Version`, `$script:ToolVersion`, `$script:ReleaseDate`, XAML `Title`, and `TxtVersionBadge` inside [Azure-InfraAuditor-GUI.ps1](Azure-InfraAuditor-GUI.ps1)
- [README.md](README.md) badge and header
- [tests/Auditor.Tests.ps1](tests/Auditor.Tests.ps1) (enforced by an automated version-consistency test)

| Version | Date | Summary |
|---------|------|---------|
| `1.1.0` | `2026-12-31` | Added built-in Az module installer/updater, Markdown &amp; Excel exports, Export All bundle, user currency + live Azure Retail Prices API + FX override, PII masking, split toolbar, Subscription filters, Portal context menus, NSG priority shadowing, `exceptions.json` suppressions, expanded unused &amp; PaaS checks (App Service, ACR, Cosmos DB, AKS), PIM annotations, Resource Locks &amp; FinOps tags, and `EPPlus.dll` preflight/CSV fallback. |
| `1.0.0` | `2026-12-25` | Initial enterprise release: read-only WPF auditor with all 5 core engines, Demo Mode, `-ValidateOnly`, HTML/CSV/JSON/remediation exports, and Pester test suite. |

---

## Notes &amp; Limitations
- **Cost Estimates &amp; Currency:** Monthly unused resource figures are calculated from USD base heuristics (or optionally refined via the public Azure Retail Prices API when **Live API Prices** is enabled) and converted into your Windows regional currency using preset or custom **FX rate overrides**. Always consult Azure Cost Management for exact invoice figures.
- **Posture Score:** The `0–100` score and letter grade (`A–F`) provide a quick executive directional indicator weighted by finding severity; it does not replace Microsoft Defender for Cloud Secure Score or formal compliance audits.
