# Changelog

All notable changes to **Azure Infrastructure Auditor** (`Azure-InfraAuditor-GUI.ps1`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-12-31

### Added
- **Built-in Az PowerShell Module Manager** — Overview tab *Az PowerShell Module Readiness* card adds row checkboxes, **Update existing** toggle, **Check Updates** (`Get-AuditModuleUpdates`, querying `PSGallery` with a `Latest` version column), **Install Core Az**, **Install Selected**, and **Refresh** buttons, plus an interactive prompt when clicking **Connect Azure** without `Az.Accounts`. Installs/updates allowlisted official `Az.*` modules with `-Scope CurrentUser`, TLS 1.2, dynamic `-AcceptLicense` compatibility, NuGet bootstrapping, live progress logging, and cancellation support (never uses `-SkipPublisherCheck`).
- **Markdown Report Export (`.md`)** — GitHub-Flavored Markdown exporter (`New-AzureAuditMarkdownReport` + `ConvertTo-AuditMarkdownCell`) escaping pipes, line breaks, and inline HTML angle brackets.
- **User Currency, Live Retail Prices API & FX Rate Override** — Auto-detects Windows regional currency (16 presets including USD, GBP, EUR, CAD, AUD, NZD, CHF, JPY, INR, SGD, SEK, NOK, DKK, ZAR, BRL, MXN), adds live **Currency** selector + inline **FX** override (`TxtFxRate` / `-FxRateOverride`), and adds optional unauthenticated **Azure Retail Prices API** (`prices.azure.com`) Managed Disk rate lookup (`ChkLivePricing` / `-UseLivePricing`) with graceful offline fallback.
- **PII Masking on Export** — Salted SHA-256 **Mask PII** toggle (`New-AuditMaskedModel` / `-MaskPii`) creating a deep-masked export copy without mutating the live UI model, with **PII MASKED** banners in HTML and Markdown reports.
- **Excel (`.xlsx`) & One-Click Export All Bundle** — Optional multi-tab Excel export via `ImportExcel` (`Export-AzureAuditExcelWorkbook`) and **Export All** bundling HTML, Markdown, 7 CSVs, JSON snapshot, and Remediation `.ps1` into one timestamped folder.
- **UX Quick Wins** — Split toolbar into two uncrowded rows (**Auditors / Pricing / Currency** and **Reports / Exceptions / Exports**), Subscription filter dropdowns on all 6 data tabs, and right-click DataGrid context menus (**Open in Azure Portal**, Copy Resource ID, Copy Resource Name, Copy Remediation).
- **Deeper Security & FinOps Coverage** — NSG inbound rule **priority shadowing** detection (higher-priority `Deny` rules), optional `exceptions.json` accepted-risk suppressions with expiration tracking (`exceptions.sample.json`, `Show suppressed` toggle, Posture Score exclusion), **Orphaned Route Tables**, **Unused NAT Gateways**, **Empty App Service Plans**, **App Service / Function App** security checks (`Az.Websites`), **ACR / Cosmos DB / AKS** public-exposure checks (`Az.ContainerRegistry`, `Az.CosmosDB`, `Az.Aks`), best-effort **Entra ID PIM** eligible-vs-standing annotations, high-privilege **Service Principal** flags, missing prod `CanNotDelete` **Resource Locks**, missing required **FinOps tags** (`Owner`, `Environment`, `CostCenter`), and Storage Account **wildcard CORS (`*`)** & missing **SAS expiration policy** checks.
- **Version-Sync Test** — Automated check verifying `VERSION`, `.NOTES`, `$script:ToolVersion`, XAML `Title`, `TxtVersionBadge`, `README.md`, and `CHANGELOG.md` stay synchronized.

### Fixed
- **`EPPlus.dll` preflight & CSV fallback for Excel export** — `Export-AzureAuditExcelWorkbook` now checks that `EPPlus.dll` exists inside the installed `ImportExcel` module directory before importing or deleting any existing `.xlsx`, catches load errors cleanly, offers to copy the reinstall command, and falls back to Excel-ready CSV export.
- **Hashtable property lookup in Storage Security evaluation** — Fixed `.PSObject.Properties` checks for `HasWildcardCors` and `HasSasExpirationPolicy` so both hashtables and `PSCustomObject` inputs are evaluated.
- **Silenced locked-down `%APPDATA%` warnings** — Added `-ErrorAction SilentlyContinue` to `Test-Path` in `Get-AuditSettings` and `Save-AuditSettings`.

### Changed
- **Version** — Bumped to `1.1.0` (`2026-12-31`) across `VERSION`, `.NOTES`, `$script:ToolVersion`, `$script:ReleaseDate`, XAML `Title`/`TxtVersionBadge`, `README.md`, `CHANGELOG.md`, and `tests/Auditor.Tests.ps1`.

## [1.0.0] - 2026-12-25

### Added
- **Initial Enterprise Release** — single-file, strictly read-only WPF PowerShell desktop tool (Windows PowerShell 5.1+ and PowerShell 7+).
- **Unused Resource Detector** — unattached managed disks, unassociated public IPs, orphaned NICs, orphaned NSGs, stale/orphaned disk snapshots (configurable age threshold), empty resource groups, empty availability sets, empty load balancers, and deallocated VM billing advisories with heuristic monthly cost estimates.
- **Azure VM Inventory** — multi-subscription VM inventory covering sizes (with cached vCPU/RAM lookup), OS type & image offer, power states, availability zones/sets, OS and data disks, unmanaged disk detection, host encryption/ADE, private/public IPs, VNet/Subnet, NSG coverage, managed identity, boot diagnostics, tags, and configuration hygiene checks.
- **Azure RBAC Auditor** — full role assignment export, privileged role classification (`Owner`, `User Access Administrator`, `RBAC Administrator`, `Contributor`, etc.), custom role wildcard/RBAC-write detection, direct user vs. group broad-scope flags, external/B2B guest privileged access, orphaned identities, Classic Administrator detection, and excessive Owner count alerts (>3).
- **Public Exposure Auditor** — complete Public IP inventory (SKU, allocation, IP, FQDN, association, idle state), retiring Basic SKU warnings, unprotected public-IP NICs without NSGs, deep inbound NSG rule analysis with proper port-range expansion (`22`, `3380-3395`, `*`, `DestinationPortRanges` arrays) and effective exposure correlation, plus optional supplementary SQL Server / Key Vault public access checks.
- **Storage Security Auditor** — HTTPS-only enforcement, minimum TLS version (`< TLS1_2`), account-level blob public access and container-level anonymous access checks (with graceful RBAC/firewall fallback), network firewall default action / wildcard IP rules / private endpoints, Shared Key access, cross-tenant replication, legacy GPv1 accounts, blob soft delete/versioning, SFTP/NFSv3 protocol surface, and CMK advisories.
- **Modern WPF Interface** — 8 tabbed views (Overview, All Findings with detail inspector, Unused Resources, VM Inventory, RBAC Auditor, Public Exposure split view, Storage Security, and Activity Log), 6 KPI cards, live filtering & search, non-blocking background runspace with cancellation & progress bar, and multi-subscription picker.
- **Hardened Exports** — self-contained offline HTML Executive Report (XSS-encoded, print-ready, zero external CDNs/JS), 7 OWASP formula-injection-safe CSVs, SIEM/BI-ready JSON snapshot, and a review-only `SupportsShouldProcess` dry-run remediation script.
- **Offline Demo Mode (`-DemoMode`)** and headless CI verification mode (`-ValidateOnly`).
- **Automated Pester Test Suite** (`tests/Auditor.Tests.ps1`).
