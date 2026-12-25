# Changelog

All notable changes to **Azure Infrastructure Auditor** (`Azure-InfraAuditor-GUI.ps1`) will be documented in this file.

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
- **Built-in Az Module Installer** — Overview tab *Az PowerShell Module Readiness* card now includes selectable checkboxes plus **Install Core Az**, **Install Selected**, and **Refresh** buttons (and an interactive prompt when clicking **Connect Azure** without `Az.Accounts`). Installs allowlisted `Az.*` modules from `PSGallery` with `-Scope CurrentUser`, TLS 1.2, dynamic `-AcceptLicense` compatibility, NuGet bootstrapping, live progress logging, and cancellation support (never uses `-SkipPublisherCheck`).
- **Automated Pester Test Suite** (`tests/Auditor.Tests.ps1`).
