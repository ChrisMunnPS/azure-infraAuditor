#Requires -Version 5.1
<#
.SYNOPSIS
    Enterprise WPF PowerShell tool for Azure infrastructure inventory, security posture auditing,
    and unused resource detection across one or more Azure subscriptions.

.DESCRIPTION
    Performs a strictly read-only, least-privilege audit across selected Azure subscriptions using
    official Az PowerShell modules, surfacing actionable security, governance, and cost-hygiene
    findings without executing any changes in Azure.

    Included Auditors (all selectable individually or together):
      1. Unused Resource Detector : Unattached managed disks, unassociated public IPs, orphaned
                                    NICs, orphaned NSGs, stale/orphaned snapshots, empty resource
                                    groups, empty availability sets, unused load balancers, and
                                    deallocated VM advisories.
      2. Azure VM Inventory       : VM sizes (with vCPU/RAM when available), OS & image details,
                                    power states, OS/data disks, encryption, private/public IPs,
                                    VNet/Subnet, NSG attachment, managed identity, boot diagnostics,
                                    tags, and configuration hygiene checks.
      3. Azure RBAC Auditor       : Full role assignment export, privileged role detection (Owner,
                                    User Access Admin, RBAC Admin, Contributor, etc.), custom roles
                                    with wildcard/privileged actions, direct user vs group drift,
                                    external/guest accounts, orphaned identities, classic admins,
                                    and excessive Owner count alerts.
      4. Public Exposure Auditor  : Public IP inventory (SKU, allocation, association, idle state)
                                    and deep NSG rule analysis with proper port-range expansion,
                                    effective Internet exposure correlation, management/database
                                    port detection, wildcard Allow rules, NICs missing NSGs, and
                                    optional PaaS public-network-access checks (SQL/KV/WebApps).
      5. Storage Security Auditor : HTTPS-only enforcement, minimum TLS version, blob public access
                                    and anonymous container checks, shared key access, default OAuth,
                                    network firewall default action / IP rules / private endpoints,
                                    cross-tenant replication, CMK/infrastructure encryption, soft
                                    delete/versioning, SFTP/NFSv3, and legacy storage kind flags.

    Hardened Exports:
      * Self-contained offline HTML Executive Report (zero external CDNs/JS, strict HTML encoding)
      * Formula-injection-safe CSVs (OWASP neutralization) for unified findings + every auditor
      * SIEM/BI-ready JSON snapshot
      * Review-only remediation PowerShell script (SupportsShouldProcess, dry-run default)

.PARAMETER OutputDirectory
    Folder for logs, HTML executive reports, CSVs, JSON snapshots, and review-only remediation scripts.
    Defaults to the last folder chosen in the UI (%APPDATA%\AzureInfraAuditor\settings.json), or .\Reports.

.PARAMETER TenantId
    Optional Microsoft Entra ID tenant GUID or verified domain name to target during sign-in.

.PARAMETER SubscriptionIds
    Optional list of Azure subscription IDs to pre-select for auditing.

.PARAMETER ClientId
    Optional Entra ID application (client) ID for certificate-based service principal sign-in.

.PARAMETER CertificateThumbprint
    Optional local certificate thumbprint paired with -ClientId and -TenantId for unattended sign-in.

.PARAMETER SnapshotAgeDays
    Age threshold in days for flagging old disk snapshots (7 to 730, default 90).

.PARAMETER DemoMode
    Launches with synthetic multi-subscription sample data watermarked as DEMO DATA for safe offline
    evaluation without connecting to Azure.

.PARAMETER ValidateOnly
    Loads XAML, validates all named controls, verifies worker runspace function injection, runs
    security encoder and auditor self-tests, validates HTML/remediation output, and exits with code 0
    without displaying the window or writing files.

.PARAMETER AutoRun
    When combined with -DemoMode, automatically executes the demo audit immediately after the window opens.

.EXAMPLE
    powershell.exe -STA -File .\Azure-InfraAuditor-GUI.ps1

.EXAMPLE
    pwsh -STA -File .\Azure-InfraAuditor-GUI.ps1 -DemoMode -AutoRun

.EXAMPLE
    pwsh -STA -File .\Azure-InfraAuditor-GUI.ps1 -TenantId "contoso.onmicrosoft.com" -SnapshotAgeDays 60

.EXAMPLE
    pwsh -STA -File .\Azure-InfraAuditor-GUI.ps1 -ValidateOnly

.NOTES
    Version : 1.1.0
    Requires: Windows PowerShell 5.1+ or PowerShell 7+ (Windows, STA thread)
    Modules : Az.Accounts (required for live mode)
              Az.Resources, Az.Compute, Az.Network, Az.Storage (recommended; graceful per-module degradation)
              Az.Sql, Az.KeyVault, Az.Websites (optional supplementary public exposure checks)

    Least-privilege READ-ONLY Azure RBAC roles:
        Minimum : Reader (plus Security Reader / User Access Administrator read equivalent where needed)
        Optional: Storage Blob Data Reader (for anonymous container access checks on firewalled accounts)

    Security posture:
        * Strictly read-only: zero resource creation, modification, or deletion cmdlets are executed.
        * No secrets, tokens, or certificate thumbprints persisted to disk.
        * CSV formula-injection neutralization and strict HTML output encoding enforced.
#>

[CmdletBinding()]
param(
    [string]$OutputDirectory,
    [string]$TenantId,
    [string[]]$SubscriptionIds,
    [string]$ClientId,
    [string]$CertificateThumbprint,
    [ValidateRange(7, 730)]
    [int]$SnapshotAgeDays = 90,
    [string]$CurrencyCode,
    [double]$FxRateOverride = 0,
    [string]$ExceptionsFile,
    [switch]$UseLivePricing,
    [switch]$MaskPii,
    [switch]$DemoMode,
    [switch]$ValidateOnly,
    [switch]$AutoRun
)

# ---------------------------------------------------------------------------------------------------
# Version & Metadata
# ---------------------------------------------------------------------------------------------------
$script:ToolName    = 'Azure Infrastructure Auditor'
$script:ToolShort   = 'Azure Infra Auditor'
$script:ToolVersion = '1.1.0'
$script:ReleaseDate = '2026-12-31'
$script:RepoUrl     = 'https://github.com/ChrisMunnPS/azure-infraAuditor'

# ---------------------------------------------------------------------------------------------------
# Non-sensitive settings persistence (%APPDATA%\AzureInfraAuditor\settings.json)
# ---------------------------------------------------------------------------------------------------
$script:SettingsDir  = Join-Path $env:APPDATA 'AzureInfraAuditor'
$script:SettingsFile = Join-Path $script:SettingsDir 'settings.json'

function Get-AuditSettings {
    $defaults = @{
        OutputDirectory   = ''
        SnapshotAgeDays   = 90
        CurrencyCode      = ''
        FxRateOverride    = 0.0
        UseLivePricing    = $false
        MaskPii           = $false
        ExceptionsFile    = ''
        RunUnused         = $true
        RunVmInventory    = $true
        RunRbac           = $true
        RunPublicExposure = $true
        RunStorage        = $true
    }
    try {
        if (Test-Path -LiteralPath $script:SettingsFile -ErrorAction SilentlyContinue) {
            $raw = Get-Content -LiteralPath $script:SettingsFile -Raw -Encoding UTF8 -ErrorAction Stop
            $obj = $raw | ConvertFrom-Json -ErrorAction Stop
            foreach ($key in @($defaults.Keys)) {
                if ($obj.PSObject.Properties[$key] -and $null -ne $obj.$key) {
                    $defaults[$key] = $obj.$key
                }
            }
        }
    } catch { }
    return $defaults
}

function Save-AuditSettings {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Settings)
    try {
        if (-not (Test-Path -LiteralPath $script:SettingsDir -ErrorAction SilentlyContinue)) {
            New-Item -Path $script:SettingsDir -ItemType Directory -Force -ErrorAction Stop | Out-Null
        }
        $safe = [ordered]@{
            OutputDirectory   = [string]$Settings.OutputDirectory
            SnapshotAgeDays   = [int]$Settings.SnapshotAgeDays
            CurrencyCode      = [string]$Settings.CurrencyCode
            FxRateOverride    = [double]$Settings.FxRateOverride
            UseLivePricing    = [bool]$Settings.UseLivePricing
            MaskPii           = [bool]$Settings.MaskPii
            ExceptionsFile    = [string]$Settings.ExceptionsFile
            RunUnused         = [bool]$Settings.RunUnused
            RunVmInventory    = [bool]$Settings.RunVmInventory
            RunRbac           = [bool]$Settings.RunRbac
            RunPublicExposure = [bool]$Settings.RunPublicExposure
            RunStorage        = [bool]$Settings.RunStorage
        }
        $json = $safe | ConvertTo-Json -Depth 4
        [System.IO.File]::WriteAllText($script:SettingsFile, $json, (New-Object System.Text.UTF8Encoding($false)))
    } catch { }
}

# ---------------------------------------------------------------------------------------------------
# Ensure STA apartment state for WPF (respects host execution policy; never passes Bypass)
# ---------------------------------------------------------------------------------------------------
if (-not $ValidateOnly -and [System.Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
    $exePath = [System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
    $argList = @('-NoProfile', '-STA', '-File', ('"{0}"' -f $PSCommandPath))
    if ($OutputDirectory)       { $argList += @('-OutputDirectory', ('"{0}"' -f $OutputDirectory)) }
    if ($TenantId)              { $argList += @('-TenantId', ('"{0}"' -f $TenantId)) }
    if ($SubscriptionIds)       { $argList += @('-SubscriptionIds', (($SubscriptionIds | ForEach-Object { '"{0}"' -f $_ }) -join ',')) }
    if ($ClientId)              { $argList += @('-ClientId', ('"{0}"' -f $ClientId)) }
    if ($CertificateThumbprint) { $argList += @('-CertificateThumbprint', ('"{0}"' -f $CertificateThumbprint)) }
    if ($PSBoundParameters.ContainsKey('SnapshotAgeDays')) { $argList += @('-SnapshotAgeDays', [string]$SnapshotAgeDays) }
    if ($CurrencyCode)          { $argList += @('-CurrencyCode', ('"{0}"' -f $CurrencyCode)) }
    if ($FxRateOverride -gt 0)  { $argList += @('-FxRateOverride', [string]$FxRateOverride) }
    if ($ExceptionsFile)        { $argList += @('-ExceptionsFile', ('"{0}"' -f $ExceptionsFile)) }
    if ($UseLivePricing)        { $argList += '-UseLivePricing' }
    if ($MaskPii)               { $argList += '-MaskPii' }
    if ($DemoMode)              { $argList += '-DemoMode' }
    if ($AutoRun)               { $argList += '-AutoRun' }
    Start-Process -FilePath $exePath -ArgumentList ($argList -join ' ') | Out-Null
    exit 0
}

# ---------------------------------------------------------------------------------------------------
# Validate optional CLI identity inputs
# ---------------------------------------------------------------------------------------------------
if ($TenantId) {
    $TenantId = $TenantId.Trim()
    if ($TenantId -notmatch '^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)+)$') {
        throw "Invalid -TenantId format. Supply a tenant GUID or verified DNS domain name."
    }
}
if ($ClientId) {
    $ClientId = $ClientId.Trim()
    if ($ClientId -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') {
        throw "Invalid -ClientId format. Supply a valid Entra ID application GUID."
    }
}
if ($CertificateThumbprint) {
    $CertificateThumbprint = ($CertificateThumbprint -replace '\s+', '').ToUpperInvariant()
    if ($CertificateThumbprint -notmatch '^[0-9A-F]{40}$') {
        throw "Invalid -CertificateThumbprint format. Expected a 40-character hexadecimal SHA-1 thumbprint."
    }
}

# ---------------------------------------------------------------------------------------------------
# Resolve output directory
# ---------------------------------------------------------------------------------------------------
$script:ScriptRoot = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$script:LoadedSettings = Get-AuditSettings
$script:OutputDir = if (-not [string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $OutputDirectory.Trim()
} elseif (-not [string]::IsNullOrWhiteSpace($script:LoadedSettings.OutputDirectory)) {
    [string]$script:LoadedSettings.OutputDirectory
} else {
    Join-Path $script:ScriptRoot 'Reports'
}

# ---------------------------------------------------------------------------------------------------
# Reference Catalogs (RBAC Risk, Sensitive Ports, Disk Cost Estimates)
# ---------------------------------------------------------------------------------------------------
$script:PrivilegedRbacRoles = @{
    'Owner'                                  = @{ Level = 'Critical'; Reason = 'Full access to manage all resources including access delegation.' }
    'User Access Administrator'              = @{ Level = 'Critical'; Reason = 'Can grant or revoke any Azure RBAC access including Owner.' }
    'Role Based Access Control Administrator'= @{ Level = 'Critical'; Reason = 'Can manage RBAC role assignments across the assigned scope.' }
    'Contributor'                            = @{ Level = 'High';     Reason = 'Can create, modify, and delete all resources (except RBAC).' }
    'Security Admin'                         = @{ Level = 'High';     Reason = 'Can modify security policies and Defender for Cloud settings.' }
    'Key Vault Administrator'                = @{ Level = 'High';     Reason = 'Full data-plane access to secrets, keys, and certificates.' }
    'Virtual Machine Contributor'            = @{ Level = 'High';     Reason = 'Can manage VMs and execute arbitrary commands via extensions.' }
    'Network Contributor'                    = @{ Level = 'High';     Reason = 'Can modify VNets, NSGs, firewalls, and public exposures.' }
    'Storage Account Contributor'            = @{ Level = 'High';     Reason = 'Can retrieve storage account access keys (full data-plane control).' }
    'SQL Security Manager'                   = @{ Level = 'High';     Reason = 'Can manage SQL auditing, threat detection, and security policies.' }
    'Managed Identity Contributor'           = @{ Level = 'High';     Reason = 'Can create and assign managed identities.' }
    'Automation Contributor'                 = @{ Level = 'High';     Reason = 'Can manage Automation runbooks which may run with elevated access.' }
    'Deployment Environments Admin'          = @{ Level = 'Medium';   Reason = 'Can administer deployment environments and catalogs.' }
    'Backup Contributor'                     = @{ Level = 'Medium';   Reason = 'Can manage and potentially delete backup vaults/policies.' }
    'Logic App Contributor'                  = @{ Level = 'Medium';   Reason = 'Can manage Logic Apps and API connections.' }
    'Website Contributor'                    = @{ Level = 'Medium';   Reason = 'Can manage App Services and potentially access app secrets.' }
}

$script:SensitivePorts = @(
    @{ Port = 22;    Name = 'SSH';           Category = 'Management'; Severity = 'Critical'; CisRef = 'CIS 6.2' }
    @{ Port = 3389;  Name = 'RDP';           Category = 'Management'; Severity = 'Critical'; CisRef = 'CIS 6.1' }
    @{ Port = 23;    Name = 'Telnet';        Category = 'Management'; Severity = 'Critical'; CisRef = 'CIS 6.x' }
    @{ Port = 5985;  Name = 'WinRM HTTP';    Category = 'Management'; Severity = 'Critical'; CisRef = 'CIS 6.x' }
    @{ Port = 5986;  Name = 'WinRM HTTPS';   Category = 'Management'; Severity = 'High';     CisRef = 'CIS 6.x' }
    @{ Port = 445;   Name = 'SMB';           Category = 'Management'; Severity = 'Critical'; CisRef = 'CIS 6.x' }
    @{ Port = 135;   Name = 'MSRPC';         Category = 'Management'; Severity = 'High';     CisRef = 'CIS 6.x' }
    @{ Port = 139;   Name = 'NetBIOS';       Category = 'Management'; Severity = 'High';     CisRef = 'CIS 6.x' }
    @{ Port = 161;   Name = 'SNMP';          Category = 'Management'; Severity = 'High';     CisRef = 'CIS 6.x' }
    @{ Port = 21;    Name = 'FTP';           Category = 'Legacy';     Severity = 'High';     CisRef = 'CIS 6.x' }
    @{ Port = 1433;  Name = 'SQL Server';    Category = 'Database';   Severity = 'Critical'; CisRef = 'CIS 6.3' }
    @{ Port = 1434;  Name = 'SQL Browser';   Category = 'Database';   Severity = 'High';     CisRef = 'CIS 6.3' }
    @{ Port = 3306;  Name = 'MySQL';         Category = 'Database';   Severity = 'Critical'; CisRef = 'CIS 6.x' }
    @{ Port = 5432;  Name = 'PostgreSQL';    Category = 'Database';   Severity = 'Critical'; CisRef = 'CIS 6.x' }
    @{ Port = 1521;  Name = 'Oracle DB';     Category = 'Database';   Severity = 'Critical'; CisRef = 'CIS 6.x' }
    @{ Port = 27017; Name = 'MongoDB';       Category = 'Database';   Severity = 'Critical'; CisRef = 'CIS 6.x' }
    @{ Port = 6379;  Name = 'Redis';         Category = 'Database';   Severity = 'Critical'; CisRef = 'CIS 6.x' }
    @{ Port = 9200;  Name = 'Elasticsearch'; Category = 'Database';   Severity = 'High';     CisRef = 'CIS 6.x' }
    @{ Port = 11211; Name = 'Memcached';     Category = 'Database';   Severity = 'High';     CisRef = 'CIS 6.x' }
    @{ Port = 2049;  Name = 'NFS';           Category = 'Storage';    Severity = 'High';     CisRef = 'CIS 6.x' }
    @{ Port = 80;    Name = 'HTTP';          Category = 'Web';        Severity = 'Low';      CisRef = 'CIS 6.x' }
    @{ Port = 8080;  Name = 'HTTP Alt';      Category = 'Web';        Severity = 'Low';      CisRef = 'CIS 6.x' }
)

# Conservative USD/month per-GB heuristic for unused storage estimates (auto-converted to user currency)
$script:DiskCostPerGbMonth = @{
    'Standard_LRS'    = 0.045
    'StandardSSD_LRS' = 0.075
    'StandardSSD_ZRS' = 0.095
    'Premium_LRS'     = 0.135
    'Premium_ZRS'     = 0.168
    'PremiumV2_LRS'   = 0.081
    'UltraSSD_LRS'    = 0.120
    'Snapshot_LRS'    = 0.050
    'Snapshot_ZRS'    = 0.063
    'Default'         = 0.060
}

# Approximate FX conversion rates from USD base (clearly labeled as heuristic estimates)
$script:CurrencyCatalog = [ordered]@{
    'USD' = @{ Code = 'USD'; Symbol = '$';   Rate = 1.00;   Label = 'USD ($) - US Dollar' }
    'GBP' = @{ Code = 'GBP'; Symbol = '£';   Rate = 0.79;   Label = 'GBP (£) - British Pound' }
    'EUR' = @{ Code = 'EUR'; Symbol = '€';   Rate = 0.92;   Label = 'EUR (€) - Euro' }
    'CAD' = @{ Code = 'CAD'; Symbol = 'CA$'; Rate = 1.39;   Label = 'CAD (CA$) - Canadian Dollar' }
    'AUD' = @{ Code = 'AUD'; Symbol = 'A$';  Rate = 1.53;   Label = 'AUD (A$) - Australian Dollar' }
    'NZD' = @{ Code = 'NZD'; Symbol = 'NZ$'; Rate = 1.67;   Label = 'NZD (NZ$) - New Zealand Dollar' }
    'CHF' = @{ Code = 'CHF'; Symbol = 'CHF'; Rate = 0.88;   Label = 'CHF - Swiss Franc' }
    'JPY' = @{ Code = 'JPY'; Symbol = '¥';   Rate = 152.00; Label = 'JPY (¥) - Japanese Yen' }
    'INR' = @{ Code = 'INR'; Symbol = '₹';   Rate = 84.50;  Label = 'INR (₹) - Indian Rupee' }
    'SGD' = @{ Code = 'SGD'; Symbol = 'S$';  Rate = 1.34;   Label = 'SGD (S$) - Singapore Dollar' }
    'SEK' = @{ Code = 'SEK'; Symbol = 'kr '; Rate = 10.60;  Label = 'SEK (kr) - Swedish Krona' }
    'NOK' = @{ Code = 'NOK'; Symbol = 'kr '; Rate = 11.00;  Label = 'NOK (kr) - Norwegian Krone' }
    'DKK' = @{ Code = 'DKK'; Symbol = 'kr '; Rate = 6.86;   Label = 'DKK (kr) - Danish Krone' }
    'ZAR' = @{ Code = 'ZAR'; Symbol = 'R';   Rate = 18.20;  Label = 'ZAR (R) - South African Rand' }
    'BRL' = @{ Code = 'BRL'; Symbol = 'R$';  Rate = 5.80;   Label = 'BRL (R$) - Brazilian Real' }
    'MXN' = @{ Code = 'MXN'; Symbol = 'MX$'; Rate = 20.10;  Label = 'MXN (MX$) - Mexican Peso' }
}

$script:RequiredFinOpsTags = @('Owner', 'Environment', 'CostCenter')

function Get-DetectedCurrencyCode {
    try {
        $iso = [string][System.Globalization.RegionInfo]::CurrentRegion.ISOCurrencySymbol
        if ($iso -and $script:CurrencyCatalog.Contains($iso.ToUpperInvariant())) {
            return $iso.ToUpperInvariant()
        }
    } catch { }
    return 'USD'
}

function Resolve-AuditCurrencyInfo {
    param([AllowNull()][string]$Code)
    $key = if (-not [string]::IsNullOrWhiteSpace($Code)) { $Code.Trim().ToUpperInvariant() } else { Get-DetectedCurrencyCode }
    if ($script:CurrencyCatalog.Contains($key)) {
        return $script:CurrencyCatalog[$key]
    }
    return $script:CurrencyCatalog['USD']
}

function Convert-AuditCurrencyFromUsd {
    param(
        [double]$UsdAmount,
        [double]$Rate = 1.0,
        [string]$CurrencyCode = 'USD'
    )
    if ($UsdAmount -eq 0) { return 0.0 }
    $decimals = if ($CurrencyCode -eq 'JPY') { 0 } else { 2 }
    return [Math]::Round($UsdAmount * $Rate, $decimals)
}

function Format-AuditMoney {
    param(
        [double]$Amount,
        [string]$Symbol = '$',
        [string]$CurrencyCode = 'USD'
    )
    if ($CurrencyCode -eq 'JPY') {
        return ('{0}{1:N0}' -f $Symbol, $Amount)
    }
    return ('{0}{1:N2}' -f $Symbol, $Amount)
}

function Get-AzurePortalUrl {
    param(
        [AllowNull()][string]$ResourceId,
        [AllowNull()][string]$TenantId = ''
    )
    if ([string]::IsNullOrWhiteSpace($ResourceId) -or $ResourceId -notmatch '^/') { return '' }
    $safeRes = $ResourceId.Trim()
    if (-not [string]::IsNullOrWhiteSpace($TenantId) -and $TenantId -match '^[0-9a-fA-F\-]{36}$') {
        return ('https://portal.azure.com/#@{0}/resource{1}' -f $TenantId, $safeRes)
    }
    return ('https://portal.azure.com/#view/HubsExtension/BrowseResource/resourceId/{0}' -f [System.Uri]::EscapeDataString($safeRes))
}

function Import-AuditExceptions {
    <#
        Loads an optional exceptions.json suppression file.
        Rejects files > 5 MB or malformed JSON.
        Supported match fields: findingId, resourceId, resourceName, category (plus optional owner, reason, expiresOn YYYY-MM-DD).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -ErrorAction SilentlyContinue)) {
        throw ('Exceptions file not found: {0}' -f $Path)
    }
    $fi = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($fi.Length -gt 5MB) {
        throw ('Exceptions file exceeds 5 MB safety limit ({0} bytes).' -f $fi.Length)
    }
    $raw = Get-Content -LiteralPath $fi.FullName -Raw -Encoding UTF8 -ErrorAction Stop
    $parsed = $raw | ConvertFrom-Json -ErrorAction Stop
    $items = if ($parsed -is [System.Array]) { $parsed }
             elseif ($parsed.PSObject.Properties['exceptions']) { @($parsed.exceptions) }
             else { @($parsed) }
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($it in $items) {
        if ($null -eq $it) { continue }
        $list.Add([PSCustomObject]@{
            FindingId    = if ($it.PSObject.Properties['findingId'])    { [string]$it.findingId }    else { '' }
            ResourceId   = if ($it.PSObject.Properties['resourceId'])   { [string]$it.resourceId }   else { '' }
            ResourceName = if ($it.PSObject.Properties['resourceName']) { [string]$it.resourceName } else { '' }
            Category     = if ($it.PSObject.Properties['category'])     { [string]$it.category }     else { '' }
            Reason       = if ($it.PSObject.Properties['reason'])       { [string]$it.reason }       else { 'Accepted risk' }
            Owner        = if ($it.PSObject.Properties['owner'])        { [string]$it.owner }        else { '' }
            ExpiresOn    = if ($it.PSObject.Properties['expiresOn'])    { [string]$it.expiresOn }    else { '' }
        })
    }
    return $list.ToArray()
}

function Apply-AuditExceptions {
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()][object[]]$Findings = @(),
        [AllowEmptyCollection()][object[]]$Exceptions = @()
    )
    $today = [datetime]::UtcNow.Date
    $suppressedCount = 0
    $expiredNotes = New-Object System.Collections.Generic.List[string]
    if (-not $Exceptions -or $Exceptions.Count -eq 0) {
        return @{ Findings = $Findings; SuppressedCount = 0; ExpiredNotes = @() }
    }

    foreach ($ex in $Exceptions) {
        $isExpired = $false
        if ($ex.ExpiresOn) {
            $dt = [datetime]::MinValue
            if ([datetime]::TryParse($ex.ExpiresOn, [ref]$dt) -and $dt.Date -lt $today) {
                $isExpired = $true
                $label = if ($ex.FindingId) { $ex.FindingId } elseif ($ex.ResourceName) { $ex.ResourceName } else { $ex.ResourceId }
                $expiredNotes.Add(('Exception expired on {0} for "{1}" (Owner: {2}).' -f $dt.ToString('yyyy-MM-dd'), $label, $ex.Owner))
            }
        }
        if ($isExpired) { continue }

        foreach ($f in $Findings) {
            if ($f.Suppressed) { continue }
            $hasRule = ($ex.FindingId -or $ex.ResourceId -or $ex.ResourceName -or $ex.Category)
            if (-not $hasRule) { continue }
            $mFind = (-not $ex.FindingId)    -or ($f.FindingId -ieq $ex.FindingId)
            $mId   = (-not $ex.ResourceId)   -or ($f.ResourceId -ieq $ex.ResourceId)
            $mName = (-not $ex.ResourceName) -or ($f.ResourceName -ieq $ex.ResourceName)
            $mCat  = (-not $ex.Category)     -or ($f.Category -ieq $ex.Category)
            if ($mFind -and $mId -and $mName -and $mCat) {
                $f.Suppressed = $true
                $f.SuppressionReason = ('{0}{1}{2}' -f $ex.Reason, $(if ($ex.Owner) { " [Owner: $($ex.Owner)]" } else { '' }), $(if ($ex.ExpiresOn) { " [Expires: $($ex.ExpiresOn)]" } else { '' }))
                $suppressedCount++
            }
        }
    }
    return @{
        Findings        = $Findings
        SuppressedCount = $suppressedCount
        ExpiredNotes    = $expiredNotes.ToArray()
    }
}

# ---------------------------------------------------------------------------------------------------
# Core Security & Utility Functions (injected into background runspace)
# ---------------------------------------------------------------------------------------------------
function ConvertTo-AuditHtmlSafe {
    [CmdletBinding()]
    param([AllowNull()][string]$Text)
    if ($null -eq $Text) { return '' }
    return [System.Net.WebUtility]::HtmlEncode($Text)
}

function ConvertTo-AuditSafeCsvCell {
    <#
        Neutralizes CSV formula injection (OWASP guidance):
        Prefixes leading =, +, -, @, tab, CR, or LF with a single quote,
        except pure numeric values (e.g. -42.50).
    #>
    [CmdletBinding()]
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return '' }
    $str = [string]$Value
    if ($str.Length -eq 0) { return '' }
    # Preserve pure numbers including negative numbers
    if ($str -match '^-?\d+(\.\d+)?$') { return $str }
    $first = $str[0]
    if ($first -in @('=', '+', '-', '@', "`t", "`r", "`n")) {
        return ("'" + $str)
    }
    return $str
}

function Export-AuditSafeCsv {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Data,
        [Parameter(Mandatory)][string]$Path,
        [string[]]$Columns
    )
    $parent = Split-Path -Path $Path -Parent
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -Path $parent -ItemType Directory -Force -ErrorAction Stop | Out-Null
    }
    $sb = New-Object System.Text.StringBuilder
    if (-not $Columns -or $Columns.Count -eq 0) {
        if ($Data.Count -gt 0) {
            $Columns = @($Data[0].PSObject.Properties | ForEach-Object { $_.Name })
        } else {
            [System.IO.File]::WriteAllText($Path, '', (New-Object System.Text.UTF8Encoding($true)))
            return
        }
    }
    $headerLine = ($Columns | ForEach-Object {
        $h = (ConvertTo-AuditSafeCsvCell -Value $_) -replace '"', '""'
        '"{0}"' -f $h
    }) -join ','
    $null = $sb.AppendLine($headerLine)

    foreach ($row in $Data) {
        $cells = foreach ($col in $Columns) {
            $val = if ($row -is [System.Collections.IDictionary]) {
                if ($row.Contains($col)) { $row[$col] } else { '' }
            } elseif ($row.PSObject.Properties[$col]) {
                $row.$col
            } else {
                ''
            }
            $safe = (ConvertTo-AuditSafeCsvCell -Value $val) -replace '"', '""'
            '"{0}"' -f $safe
        }
        $null = $sb.AppendLine(($cells -join ','))
    }
    # UTF-8 with BOM opens cleanly in Microsoft Excel on Windows
    [System.IO.File]::WriteAllText($Path, $sb.ToString(), (New-Object System.Text.UTF8Encoding($true)))
}

function Get-AuditErrorText {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$ErrorRecord)
    if ($null -eq $ErrorRecord) { return 'Unknown error' }
    if ($ErrorRecord.Exception -and -not [string]::IsNullOrWhiteSpace($ErrorRecord.Exception.Message)) {
        return $ErrorRecord.Exception.Message
    }
    return [string]$ErrorRecord
}

function Write-AuditLog {
    [CmdletBinding()]
    param(
        [ValidateSet('INFO', 'WARN', 'ERROR', 'SUCCESS')]
        [string]$Level = 'INFO',
        [string]$Category = 'Core',
        [Parameter(Mandatory)][string]$Message
    )
    $ts = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $entry = [PSCustomObject]@{
        Timestamp = $ts
        Level     = $Level
        Category  = $Category
        Message   = $Message
        Line      = ('[{0}] [{1,-7}] [{2}] {3}' -f $ts, $Level, $Category, $Message)
    }
    if ($script:Sync -and $script:Sync.LogQueue) {
        $script:Sync.LogQueue.Enqueue($entry)
    }
    if ($script:Sync -and $script:Sync.LogFilePath) {
        try {
            $dir = Split-Path -Path $script:Sync.LogFilePath -Parent
            if ($dir -and -not (Test-Path -LiteralPath $dir)) {
                New-Item -Path $dir -ItemType Directory -Force -ErrorAction SilentlyContinue | Out-Null
            }
            Add-Content -LiteralPath $script:Sync.LogFilePath -Value $entry.Line -Encoding UTF8 -ErrorAction SilentlyContinue
        } catch { }
    }
}

function Set-AuditProgress {
    [CmdletBinding()]
    param(
        [int]$Percent = 0,
        [string]$Status = ''
    )
    if ($script:Sync) {
        $script:Sync.ProgressPct = [Math]::Max(0, [Math]::Min(100, $Percent))
        $script:Sync.ProgressStatus = $Status
    }
}

function Test-AuditCancelled {
    if ($script:Sync -and $script:Sync.CancelRequested) {
        throw [System.OperationCanceledException]::new('Audit cancelled by operator.')
    }
}

function Get-SubscriptionIdFromId {
    param([AllowNull()][string]$ResourceId)
    if ([string]::IsNullOrWhiteSpace($ResourceId)) { return '' }
    if ($ResourceId -match '/subscriptions/([0-9a-fA-F\-]{36})') {
        return $Matches[1].ToLowerInvariant()
    }
    return ''
}

function Get-ResourceGroupFromId {
    param([AllowNull()][string]$ResourceId)
    if ([string]::IsNullOrWhiteSpace($ResourceId)) { return '' }
    if ($ResourceId -match '/resource[Gg]roups/([^/]+)') {
        return $Matches[1]
    }
    return ''
}

function Get-ResourceNameFromId {
    param([AllowNull()][string]$ResourceId)
    if ([string]::IsNullOrWhiteSpace($ResourceId)) { return '' }
    $trimmed = $ResourceId.TrimEnd('/')
    $idx = $trimmed.LastIndexOf('/')
    if ($idx -ge 0 -and $idx -lt ($trimmed.Length - 1)) {
        return $trimmed.Substring($idx + 1)
    }
    return $trimmed
}

function Get-RbacScopeLevel {
    param([AllowNull()][string]$Scope)
    if ([string]::IsNullOrWhiteSpace($Scope)) { return 'Unknown' }
    if ($Scope -eq '/') { return 'Root' }
    if ($Scope -match '^/providers/Microsoft\.Management/managementGroups/[^/]+/?$') { return 'ManagementGroup' }
    if ($Scope -match '^/subscriptions/[^/]+/?$') { return 'Subscription' }
    if ($Scope -match '^/subscriptions/[^/]+/resource[Gg]roups/[^/]+/?$') { return 'ResourceGroup' }
    return 'Resource'
}

function ConvertTo-AuditPortRanges {
    <#
        Expands DestinationPortRange and DestinationPortRanges into normalized @{ Start; End } objects.
        Handles '*', '22', '3380-3395', and arrays thereof.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()][object]$SingleRange,
        [AllowNull()][object[]]$MultiRanges
    )
    $rawTokens = New-Object System.Collections.Generic.List[string]
    if ($null -ne $MultiRanges) {
        foreach ($r in $MultiRanges) {
            if (-not [string]::IsNullOrWhiteSpace([string]$r)) {
                $rawTokens.Add(([string]$r).Trim())
            }
        }
    }
    if ($rawTokens.Count -eq 0 -and $null -ne $SingleRange -and -not [string]::IsNullOrWhiteSpace([string]$SingleRange)) {
        $rawTokens.Add(([string]$SingleRange).Trim())
    }

    $parsed = New-Object System.Collections.Generic.List[object]
    foreach ($tok in $rawTokens) {
        if ($tok -eq '*' -or $tok -ieq 'Any') {
            $parsed.Add([PSCustomObject]@{ Start = 0; End = 65535; IsWildcard = $true; Label = '*' })
        } elseif ($tok -match '^(\d{1,5})\s*-\s*(\d{1,5})$') {
            $s = [int]$Matches[1]
            $e = [int]$Matches[2]
            if ($s -gt $e) { $tmp = $s; $s = $e; $e = $tmp }
            $s = [Math]::Max(0, [Math]::Min(65535, $s))
            $e = [Math]::Max(0, [Math]::Min(65535, $e))
            $parsed.Add([PSCustomObject]@{ Start = $s; End = $e; IsWildcard = $false; Label = ('{0}-{1}' -f $s, $e) })
        } elseif ($tok -match '^\d{1,5}$') {
            $p = [Math]::Max(0, [Math]::Min(65535, [int]$tok))
            $parsed.Add([PSCustomObject]@{ Start = $p; End = $p; IsWildcard = $false; Label = [string]$p })
        }
    }
    return $parsed.ToArray()
}

function Test-AuditSourceIsInternet {
    param(
        [AllowNull()][string]$SourcePrefix,
        [AllowNull()][string[]]$SourcePrefixes
    )
    $all = New-Object System.Collections.Generic.List[string]
    if ($SourcePrefixes) {
        foreach ($p in $SourcePrefixes) {
            if (-not [string]::IsNullOrWhiteSpace($p)) { $all.Add($p.Trim()) }
        }
    }
    if ($all.Count -eq 0 -and -not [string]::IsNullOrWhiteSpace($SourcePrefix)) {
        $all.Add($SourcePrefix.Trim())
    }
    foreach ($s in $all) {
        if ($s -in @('*', '0.0.0.0/0', '::/0', 'Internet', 'Any', '0.0.0.0')) {
            return $true
        }
    }
    return $false
}

function Get-EstimatedDiskMonthlyCost {
    param(
        [string]$SkuName,
        [double]$SizeGb,
        [hashtable]$CostTable,
        [switch]$IsSnapshot
    )
    if ($SizeGb -le 0) { return 0.0 }
    if ($IsSnapshot) {
        $rate = if ($SkuName -like '*ZRS*') { $CostTable['Snapshot_ZRS'] } else { $CostTable['Snapshot_LRS'] }
        return [Math]::Round($SizeGb * [double]$rate, 2)
    }
    $rate = if ($SkuName -and $CostTable.ContainsKey($SkuName)) { [double]$CostTable[$SkuName] } else { [double]$CostTable['Default'] }
    return [Math]::Round($SizeGb * $rate, 2)
}

function Get-AuditSeverityRank {
    param([string]$Severity)
    switch ($Severity) {
        'Critical' { return 5 }
        'High'     { return 4 }
        'Medium'   { return 3 }
        'Low'      { return 2 }
        'Info'     { return 1 }
        default    { return 0 }
    }
}

function New-AuditFinding {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$FindingId,
        [ValidateSet('Critical', 'High', 'Medium', 'Low', 'Info')]
        [Parameter(Mandatory)][string]$Severity,
        [Parameter(Mandatory)][string]$Auditor,
        [Parameter(Mandatory)][string]$Category,
        [string]$SubscriptionName = '',
        [string]$SubscriptionId = '',
        [string]$ResourceGroup = '',
        [string]$ResourceName = '',
        [string]$ResourceType = '',
        [string]$ResourceId = '',
        [Parameter(Mandatory)][string]$Issue,
        [string]$Details = '',
        [string]$Recommendation = '',
        [string]$CisRef = '',
        [double]$EstMonthlyCost = 0.0,
        [bool]$Suppressed = $false,
        [string]$SuppressionReason = ''
    )
    return [PSCustomObject]@{
        FindingId         = $FindingId
        Severity          = $Severity
        SeverityRank      = (Get-AuditSeverityRank -Severity $Severity)
        Auditor           = $Auditor
        Category          = $Category
        SubscriptionName  = $SubscriptionName
        SubscriptionId    = $SubscriptionId
        ResourceGroup     = $ResourceGroup
        ResourceName      = $ResourceName
        ResourceType      = $ResourceType
        ResourceId        = $ResourceId
        Issue             = $Issue
        Details           = $Details
        Recommendation    = $Recommendation
        CisRef            = $CisRef
        EstMonthlyCost    = [Math]::Round($EstMonthlyCost, 2)
        Suppressed        = $Suppressed
        SuppressionReason = $SuppressionReason
    }
}

function Get-AuditPostureScore {
    <#
        Computes a transparent 0-100 posture score and letter grade.
        Excludes suppressed/accepted-risk findings from the active score.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]]$Findings)
    $crit = 0; $high = 0; $med = 0; $low = 0; $info = 0; $suppressed = 0
    foreach ($f in $Findings) {
        if ($f.PSObject.Properties['Suppressed'] -and $f.Suppressed) { $suppressed++; continue }
        switch ($f.Severity) {
            'Critical' { $crit++ }
            'High'     { $high++ }
            'Medium'   { $med++ }
            'Low'      { $low++ }
            default    { $info++ }
        }
    }
    $deduction = [Math]::Min(45, $crit * 7.5) +
                 [Math]::Min(30, $high * 3.5) +
                 [Math]::Min(18, $med * 1.2) +
                 [Math]::Min(7,  $low * 0.35)
    $score = [int][Math]::Round([Math]::Max(0, [Math]::Min(100, 100 - $deduction)))
    $grade = if ($score -ge 90) { 'A' }
             elseif ($score -ge 80) { 'B' }
             elseif ($score -ge 70) { 'C' }
             elseif ($score -ge 55) { 'D' }
             else { 'F' }
    return [PSCustomObject]@{
        Score      = $score
        Grade      = $grade
        Critical   = $crit
        High       = $high
        Medium     = $med
        Low        = $low
        Info       = $info
        Suppressed = $suppressed
        Total      = ($crit + $high + $med + $low + $info)
        TotalAll   = $Findings.Count
    }
}

function Get-AzureRetailDiskRates {
    <#
        Best-effort lookup against the public, unauthenticated Azure Retail Prices API
        to refine per-GB USD/month estimates for Managed Disks in a target region.
        Falls back gracefully to built-in heuristics when offline or rate-limited.
    #>
    [CmdletBinding()]
    param(
        [string]$Region = 'eastus',
        [hashtable]$BaseCostTable = $script:DiskCostPerGbMonth,
        [int]$TimeoutSec = 8
    )
    $rates = @{}
    foreach ($k in $BaseCostTable.Keys) { $rates[$k] = [double]$BaseCostTable[$k] }
    $source = 'Heuristic USD'
    $updatedCount = 0

    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $safeRegion = ($Region -replace '[^a-zA-Z0-9]', '').ToLowerInvariant()
        if (-not $safeRegion) { $safeRegion = 'eastus' }
        # Query Azure Retail Prices API for Managed Disks in the target region (USD, Consumption)
        $filter = "serviceName eq 'Storage' and priceType eq 'Consumption' and armRegionName eq '$safeRegion' and contains(productName,'Managed Disks')"
        $uri = 'https://prices.azure.com/api/retail/prices?$filter=' + [System.Uri]::EscapeDataString($filter)
        $resp = Invoke-RestMethod -Uri $uri -Method GET -TimeoutSec $TimeoutSec -ErrorAction Stop
        if ($resp -and $resp.Items) {
            foreach ($item in $resp.Items) {
                $unit = [string]$item.unitOfMeasure
                $price = [double]$item.retailPrice
                if ($price -le 0) { continue }
                $prod = [string]$item.productName
                $meter = [string]$item.meterName
                # Estimate $/GB/mo for snapshot meters directly reported as '1 GB/Month'
                if ($unit -eq '1 GB/Month' -and $prod -like '*Snapshots*') {
                    if ($meter -like '*ZRS*') { $rates['Snapshot_ZRS'] = [Math]::Round($price, 4); $updatedCount++ }
                    elseif ($meter -like '*LRS*') { $rates['Snapshot_LRS'] = [Math]::Round($price, 4); $updatedCount++ }
                } elseif ($unit -eq '1/Month' -and $meter -match '\b(S|E|P)\d+\b') {
                    # Derive rough $/GB/mo from representative mid-tier 128 GB disks (S10, E10, P10)
                    if ($meter -match '\bP10\b' -and $prod -like '*Premium SSD*') {
                        $gbRate = [Math]::Round($price / 128.0, 4)
                        if ($gbRate -gt 0.01 -and $gbRate -lt 1.0) {
                            if ($meter -like '*ZRS*' -or $prod -like '*ZRS*') { $rates['Premium_ZRS'] = $gbRate } else { $rates['Premium_LRS'] = $gbRate }
                            $updatedCount++
                        }
                    } elseif ($meter -match '\bE10\b' -and $prod -like '*Standard SSD*') {
                        $gbRate = [Math]::Round($price / 128.0, 4)
                        if ($gbRate -gt 0.01 -and $gbRate -lt 1.0) {
                            if ($meter -like '*ZRS*' -or $prod -like '*ZRS*') { $rates['StandardSSD_ZRS'] = $gbRate } else { $rates['StandardSSD_LRS'] = $gbRate }
                            $updatedCount++
                        }
                    } elseif ($meter -match '\bS10\b' -and $prod -like '*Standard HDD*') {
                        $gbRate = [Math]::Round($price / 128.0, 4)
                        if ($gbRate -gt 0.01 -and $gbRate -lt 1.0) {
                            $rates['Standard_LRS'] = $gbRate
                            $updatedCount++
                        }
                    }
                }
            }
            if ($updatedCount -gt 0) {
                $source = ('Azure Retail API ({0}, {1} rate(s))' -f $safeRegion, $updatedCount)
            }
        }
    } catch {
        $source = ('Heuristic USD (API unavailable: {0})' -f (Get-AuditErrorText $_))
    }

    return @{
        Rates        = $rates
        Source       = $source
        UpdatedCount = $updatedCount
    }
}

function New-AuditMaskedModel {
    <#
        Returns a deep-masked copy of an audit model using a fresh cryptographically random
        128-bit salt + SHA-256 pseudonyms. Never mutates the original live UI model.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Model)

    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $saltBytes = New-Object byte[] 16
    $rng.GetBytes($saltBytes)
    $rng.Dispose()
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $cache = @{}

    $maskToken = {
        param([string]$Prefix, [AllowNull()][string]$RawValue)
        if ([string]::IsNullOrWhiteSpace($RawValue)) { return '' }
        $key = ($Prefix + '|' + $RawValue.Trim().ToLowerInvariant())
        if ($cache.ContainsKey($key)) { return $cache[$key] }
        $inputBytes = [System.Text.Encoding]::UTF8.GetBytes($RawValue.Trim().ToLowerInvariant())
        $combined = New-Object byte[] ($saltBytes.Length + $inputBytes.Length)
        [Array]::Copy($saltBytes, 0, $combined, 0, $saltBytes.Length)
        [Array]::Copy($inputBytes, 0, $combined, $saltBytes.Length, $inputBytes.Length)
        $hash = $sha.ComputeHash($combined)
        $hex = ([BitConverter]::ToString($hash) -replace '-', '').Substring(0, 8)
        $tok = ('{0}-{1}' -f $Prefix, $hex)
        $cache[$key] = $tok
        return $tok
    }

    $maskEmails = {
        param([AllowNull()][string]$Text)
        if ([string]::IsNullOrWhiteSpace($Text)) { return '' }
        return [regex]::Replace($Text, '[a-zA-Z0-9._%+\-#]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}', {
            param($m) & $maskToken 'EMAIL' $m.Value
        })
    }

    try {
        $maskedSubs = @($Model.Subscriptions | ForEach-Object {
            [PSCustomObject]@{
                Name   = $_.Name
                Id     = (& $maskToken 'SUB' ([string]$_.Id))
                Status = $_.Status
            }
        })

        $maskedFindings = @($Model.Findings | ForEach-Object {
            $f = $_
            [PSCustomObject]@{
                FindingId         = $f.FindingId
                Severity          = $f.Severity
                SeverityRank      = $f.SeverityRank
                Auditor           = $f.Auditor
                Category          = $f.Category
                SubscriptionName  = $f.SubscriptionName
                SubscriptionId    = (& $maskToken 'SUB' ([string]$f.SubscriptionId))
                ResourceGroup     = $f.ResourceGroup
                ResourceName      = (& $maskEmails ([string]$f.ResourceName))
                ResourceType      = $f.ResourceType
                ResourceId        = (& $maskEmails ([string]$f.ResourceId))
                Issue             = (& $maskEmails ([string]$f.Issue))
                Details           = (& $maskEmails ([string]$f.Details))
                Recommendation    = $f.Recommendation
                CisRef            = $f.CisRef
                EstMonthlyCost    = $f.EstMonthlyCost
                Suppressed        = [bool]$f.Suppressed
                SuppressionReason = (& $maskEmails ([string]$f.SuppressionReason))
            }
        })

        $maskedUnused = @($Model.UnusedResources | ForEach-Object {
            $u = $_
            [PSCustomObject]@{
                SubscriptionName = $u.SubscriptionName
                SubscriptionId   = (& $maskToken 'SUB' ([string]$u.SubscriptionId))
                ResourceGroup    = $u.ResourceGroup
                ResourceName     = $u.ResourceName
                ResourceType     = $u.ResourceType
                Location         = $u.Location
                Details          = $u.Details
                AgeDays          = $u.AgeDays
                EstMonthlyCost   = $u.EstMonthlyCost
                Severity         = $u.Severity
                Recommendation   = $u.Recommendation
                ResourceId       = $u.ResourceId
            }
        })

        $maskedRbac = @($Model.RbacAssignments | ForEach-Object {
            $r = $_
            [PSCustomObject]@{
                SubscriptionName = $r.SubscriptionName
                SubscriptionId   = (& $maskToken 'SUB' ([string]$r.SubscriptionId))
                PrincipalName    = (& $maskToken 'USER' ([string]$r.PrincipalName))
                SignInName       = if ($r.SignInName) { (& $maskToken 'EMAIL' ([string]$r.SignInName)) } else { '' }
                ObjectType       = $r.ObjectType
                ObjectId         = (& $maskToken 'OBJ' ([string]$r.ObjectId))
                RoleName         = $r.RoleName
                IsCustomRole     = $r.IsCustomRole
                RiskLevel        = $r.RiskLevel
                ScopeLevel       = $r.ScopeLevel
                Scope            = (& $maskEmails ([string]$r.Scope))
                IsExternal       = $r.IsExternal
                IsOrphaned       = $r.IsOrphaned
                IsClassicAdmin   = $r.IsClassicAdmin
                Flags            = (& $maskEmails ([string]$r.Flags))
                AssignmentId     = (& $maskToken 'ASN' ([string]$r.AssignmentId))
            }
        })

        return [PSCustomObject]@{
            IsDemo            = [bool]$Model.IsDemo
            IsMasked          = $true
            GeneratedLocal    = $Model.GeneratedLocal
            TenantId          = (& $maskToken 'TENANT' ([string]$Model.TenantId))
            Operator          = (& $maskToken 'OP' ([string]$Model.Operator))
            ToolVersion       = $Model.ToolVersion
            SnapshotAgeDays   = $Model.SnapshotAgeDays
            SuppressedCount   = $Model.SuppressedCount
            PricingSource     = if ($Model.PSObject.Properties['PricingSource']) { $Model.PricingSource } else { 'Heuristic USD' }
            Subscriptions     = $maskedSubs
            Posture           = $Model.Posture
            TotalMonthlyWaste = $Model.TotalMonthlyWaste
            Findings          = $maskedFindings
            UnusedResources   = $maskedUnused
            VmInventory       = @($Model.VmInventory)
            RbacAssignments   = $maskedRbac
            PublicIps         = @($Model.PublicIps)
            RiskyNsgRules     = @($Model.RiskyNsgRules)
            StorageAccounts   = @($Model.StorageAccounts)
            ModuleNotes       = @($Model.ModuleNotes)
        }
    } finally {
        $sha.Dispose()
    }
}

function Get-AuditModuleStatus {
    $modules = @(
        'Az.Accounts', 'Az.Resources', 'Az.Compute', 'Az.Network', 'Az.Storage',
        'Az.Sql', 'Az.KeyVault', 'Az.Websites', 'Az.ContainerRegistry', 'Az.CosmosDB', 'Az.Aks'
    )
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($m in $modules) {
        $found = Get-Module -ListAvailable -Name $m -ErrorAction SilentlyContinue | Sort-Object Version -Descending | Select-Object -First 1
        $role = switch ($m) {
            'Az.Accounts'          { 'Required (Auth & Subscriptions)' }
            'Az.Resources'         { 'Core (RBAC, Locks, RGs)' }
            'Az.Compute'           { 'Core (VMs, Disks, Snapshots)' }
            'Az.Network'           { 'Core (PIPs, NICs, NSGs, LBs, NAT)' }
            'Az.Storage'           { 'Core (Storage Security)' }
            'Az.Websites'          { 'Optional (App Services & Plans)' }
            'Az.ContainerRegistry' { 'Optional (ACR Exposure)' }
            'Az.CosmosDB'          { 'Optional (Cosmos DB Exposure)' }
            'Az.Aks'               { 'Optional (AKS API Exposure)' }
            default                { 'Optional (PaaS Public Exposure)' }
        }
        $isCore = ($m -in @('Az.Accounts', 'Az.Resources', 'Az.Compute', 'Az.Network', 'Az.Storage'))
        $isInstalled = ($null -ne $found)
        $list.Add([PSCustomObject]@{
            Selected        = ($isCore -and -not $isInstalled)
            Module          = $m
            Installed       = $isInstalled
            Version         = if ($found) { [string]$found.Version } else { 'Not installed' }
            LatestVersion   = '—'
            UpdateAvailable = $false
            Tier            = if ($isCore) { 'Core' } else { 'Optional' }
            Role            = $role
        })
    }
    return $list.ToArray()
}

function Get-AuditModuleUpdates {
    <#
        Queries PSGallery via Find-Module for currently installed Az modules.
        Read-only check; never modifies installed modules.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][object[]]$CurrentModules)
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    } catch { }
    $updates = @{}
    $installed = @($CurrentModules | Where-Object { $_.Installed })
    $total = [Math]::Max(1, $installed.Count)
    $i = 0
    foreach ($mod in $installed) {
        Test-AuditCancelled
        $i++
        Set-AuditProgress -Percent ([int](($i / $total) * 95)) -Status ('Checking PSGallery for {0} ({1}/{2})...' -f $mod.Module, $i, $total)
        try {
            $remote = Find-Module -Name $mod.Module -Repository PSGallery -ErrorAction Stop
            if ($remote -and $remote.Version) {
                $localVer  = [version]$mod.Version
                $remoteVer = [version]$remote.Version
                $updates[$mod.Module] = @{
                    Latest          = [string]$remoteVer
                    UpdateAvailable = ($remoteVer -gt $localVer)
                }
            }
        } catch {
            Write-AuditLog -Level 'WARN' -Category 'Modules' -Message ('Could not query update for {0}: {1}' -f $mod.Module, (Get-AuditErrorText $_))
        }
    }
    return [PSCustomObject]@{
        JobType = 'ModuleCheck'
        Updates = $updates
    }
}

function Install-AuditAzModules {
    <#
        Installs or updates allowlisted Az PowerShell modules for the current user from PSGallery.
        Never uses -SkipPublisherCheck and never modifies Azure resources.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string[]]$ModuleNames,
        [switch]$UpdateExisting
    )
    $allowlist = @(
        'Az.Accounts', 'Az.Resources', 'Az.Compute', 'Az.Network', 'Az.Storage',
        'Az.Sql', 'Az.KeyVault', 'Az.Websites', 'Az.ContainerRegistry', 'Az.CosmosDB', 'Az.Aks'
    )
    $targets = New-Object System.Collections.Generic.List[string]
    foreach ($name in $ModuleNames) {
        $trimmed = ([string]$name).Trim()
        if ($trimmed -and ($allowlist -contains $trimmed) -and (-not $targets.Contains($trimmed))) {
            $targets.Add($trimmed)
        }
    }
    if ($targets.Count -eq 0) {
        throw 'No valid allowlisted Az modules were specified for installation.'
    }

    # Ensure TLS 1.2 for PSGallery on Windows PowerShell 5.1
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    } catch { }

    Set-AuditProgress -Percent 5 -Status 'Checking NuGet provider and PowerShell Gallery...'
    Write-AuditLog -Level 'INFO' -Category 'Modules' -Message ('Preparing to install module(s) for CurrentUser: {0}' -f ($targets -join ', '))

    try {
        $nuget = Get-PackageProvider -Name 'NuGet' -ListAvailable -ErrorAction SilentlyContinue | Where-Object { [version]$_.Version -ge [version]'2.8.5.201' } | Select-Object -First 1
        if (-not $nuget) {
            Write-AuditLog -Level 'INFO' -Category 'Modules' -Message 'Bootstrapping NuGet package provider (CurrentUser)...'
            Install-PackageProvider -Name 'NuGet' -MinimumVersion '2.8.5.201' -Scope CurrentUser -Force -ErrorAction Stop | Out-Null
        }
    } catch {
        Write-AuditLog -Level 'WARN' -Category 'Modules' -Message ('NuGet provider bootstrap warning: {0}' -f (Get-AuditErrorText $_))
    }

    $installCmd = Get-Command -Name 'Install-Module' -ErrorAction Stop
    $supportsAcceptLicense = $installCmd.Parameters.ContainsKey('AcceptLicense')

    $succeeded = New-Object System.Collections.Generic.List[string]
    $skipped   = New-Object System.Collections.Generic.List[string]
    $failed    = New-Object System.Collections.Generic.List[string]

    $total = $targets.Count
    $idx = 0
    foreach ($mod in $targets) {
        Test-AuditCancelled
        $idx++
        $pct = [int](10 + (($idx - 1) / [Math]::Max(1, $total)) * 85)
        Set-AuditProgress -Percent $pct -Status ('Installing {0} ({1}/{2}) from PSGallery...' -f $mod, $idx, $total)

        if ((Get-Module -ListAvailable -Name $mod -ErrorAction SilentlyContinue) -and (-not $UpdateExisting)) {
            Write-AuditLog -Level 'INFO' -Category 'Modules' -Message ('{0} is already installed; skipping.' -f $mod)
            $skipped.Add($mod)
            continue
        }

        try {
            $actionVerb = if ($UpdateExisting -and (Get-Module -ListAvailable -Name $mod -ErrorAction SilentlyContinue)) { 'Updating' } else { 'Installing' }
            Write-AuditLog -Level 'INFO' -Category 'Modules' -Message ('{0} {1} (-Scope CurrentUser -Repository PSGallery)...' -f $actionVerb, $mod)
            $params = @{
                Name         = $mod
                Scope        = 'CurrentUser'
                Repository   = 'PSGallery'
                AllowClobber = $true
                Force        = $true
                ErrorAction  = 'Stop'
            }
            if ($supportsAcceptLicense) { $params['AcceptLicense'] = $true }
            Install-Module @params
            $succeeded.Add($mod)
            Write-AuditLog -Level 'SUCCESS' -Category 'Modules' -Message ('{0} completed for {1}.' -f $actionVerb, $mod)
        } catch {
            $err = Get-AuditErrorText $_
            $failed.Add(('{0} ({1})' -f $mod, $err))
            Write-AuditLog -Level 'ERROR' -Category 'Modules' -Message ('Failed to install {0}: {1}' -f $mod, $err)
        }
    }

    return [PSCustomObject]@{
        JobType   = 'ModuleInstall'
        Succeeded = $succeeded.ToArray()
        Skipped   = $skipped.ToArray()
        Failed    = $failed.ToArray()
    }
}


# ===================================================================================================
# AUDITOR 1: UNUSED RESOURCE DETECTOR (pure evaluation + live Az collector)
# ===================================================================================================
function Invoke-UnusedResourceEvaluation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$SubscriptionName,
        [Parameter(Mandatory)][string]$SubscriptionId,
        [AllowEmptyCollection()][object[]]$Disks = @(),
        [AllowEmptyCollection()][object[]]$PublicIps = @(),
        [AllowEmptyCollection()][object[]]$Nics = @(),
        [AllowEmptyCollection()][object[]]$Nsgs = @(),
        [AllowEmptyCollection()][object[]]$Snapshots = @(),
        [AllowEmptyCollection()][object[]]$ResourceGroups = @(),
        [AllowEmptyCollection()][object[]]$AvailabilitySets = @(),
        [AllowEmptyCollection()][object[]]$LoadBalancers = @(),
        [AllowEmptyCollection()][object[]]$RouteTables = @(),
        [AllowEmptyCollection()][object[]]$NatGateways = @(),
        [AllowEmptyCollection()][object[]]$AppServicePlans = @(),
        [AllowEmptyCollection()][object[]]$VmRecords = @(),
        [hashtable]$ExistingDiskIds = @{},
        [int]$SnapshotAgeDays = 90,
        [hashtable]$DiskCostTable = $script:DiskCostPerGbMonth
    )
    $unused   = New-Object System.Collections.Generic.List[object]
    $findings = New-Object System.Collections.Generic.List[object]
    $nowUtc   = [datetime]::UtcNow
    $idx      = 0

    # 1. Unattached Managed Disks
    foreach ($d in $Disks) {
        $isUnattached = ($d.DiskState -eq 'Unattached') -or [string]::IsNullOrWhiteSpace([string]$d.ManagedBy)
        if ($d.DiskState -in @('Attached', 'ActiveSAS', 'Reserved')) { $isUnattached = $false }
        if ($isUnattached) {
            $idx++
            $ageDays = if ($d.TimeCreated) { [int][Math]::Max(0, ($nowUtc - ([datetime]$d.TimeCreated).ToUniversalTime()).TotalDays) } else { -1 }
            $sku = if ($d.SkuName) { [string]$d.SkuName } else { 'Standard_LRS' }
            $sizeGb = [double]$d.DiskSizeGB
            $est = Get-EstimatedDiskMonthlyCost -SkuName $sku -SizeGb $sizeGb -CostTable $DiskCostTable
            $reason = if ($ageDays -ge 0) { ('Disk unattached ({0} days since creation); SKU {1}, {2} GB.' -f $ageDays, $sku, $sizeGb) } else { ('Disk unattached; SKU {0}, {1} GB.' -f $sku, $sizeGb) }
            $sev = if ($est -ge 20 -or $ageDays -ge 90) { 'High' } else { 'Medium' }
            $unused.Add([PSCustomObject]@{
                SubscriptionName = $SubscriptionName
                SubscriptionId   = $SubscriptionId
                ResourceGroup    = [string]$d.ResourceGroupName
                ResourceName     = [string]$d.Name
                ResourceType     = 'Managed Disk'
                Location         = [string]$d.Location
                Details          = ('{0} | {1} GB | State: {2}' -f $sku, $sizeGb, $d.DiskState)
                AgeDays          = if ($ageDays -ge 0) { $ageDays } else { $null }
                EstMonthlyCost   = $est
                Severity         = $sev
                Recommendation   = 'Snapshot if retention is required, confirm with owner, then delete unattached disk.'
                ResourceId       = [string]$d.Id
            })
            $findings.Add((New-AuditFinding -FindingId ('UNU-DSK-{0:D4}' -f $idx) -Severity $sev -Auditor 'Unused Resource Detector' `
                -Category 'Unattached Disk' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
                -ResourceGroup $d.ResourceGroupName -ResourceName $d.Name -ResourceType 'Microsoft.Compute/disks' `
                -ResourceId $d.Id -Issue 'Unattached managed disk incurring storage cost' -Details $reason `
                -Recommendation 'Verify disk is not reserved for DR/snapshot, back up if needed, and remove.' -EstMonthlyCost $est))
        }
    }

    # 2. Unassociated Public IPs
    foreach ($p in $PublicIps) {
        $hasAssoc = (-not [string]::IsNullOrWhiteSpace([string]$p.AssociatedTo)) -and ($p.AssociatedTo -ne 'Unattached')
        if (-not $hasAssoc) {
            $idx++
            $sku = if ($p.SkuName) { [string]$p.SkuName } else { 'Standard' }
            $est = if ($sku -eq 'Standard') { 3.65 } else { 2.92 }
            $unused.Add([PSCustomObject]@{
                SubscriptionName = $SubscriptionName
                SubscriptionId   = $SubscriptionId
                ResourceGroup    = [string]$p.ResourceGroupName
                ResourceName     = [string]$p.Name
                ResourceType     = 'Public IP'
                Location         = [string]$p.Location
                Details          = ('{0} / {1} | IP: {2}' -f $sku, $p.AllocationMethod, $(if ($p.IpAddress) { $p.IpAddress } else { 'Not assigned' }))
                AgeDays          = $null
                EstMonthlyCost   = $est
                Severity         = 'Medium'
                Recommendation   = 'Verify no DNS A-record references this IP, then release to cut idle cost and attack surface.'
                ResourceId       = [string]$p.Id
            })
            $findings.Add((New-AuditFinding -FindingId ('UNU-PIP-{0:D4}' -f $idx) -Severity 'Medium' -Auditor 'Unused Resource Detector' `
                -Category 'Unassociated Public IP' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
                -ResourceGroup $p.ResourceGroupName -ResourceName $p.Name -ResourceType 'Microsoft.Network/publicIPAddresses' `
                -ResourceId $p.Id -Issue 'Public IP address is not associated with any resource' `
                -Details ('SKU: {0}, Allocation: {1}, Address: {2}.' -f $sku, $p.AllocationMethod, $(if ($p.IpAddress) { $p.IpAddress } else { 'Dynamic/None' })) `
                -Recommendation 'Check external DNS records, then disassociate/delete the unused Public IP.' -EstMonthlyCost $est))
        }
    }

    # 3. Orphaned NICs
    foreach ($n in $Nics) {
        $isOrphan = [string]::IsNullOrWhiteSpace([string]$n.VirtualMachineId) -and [string]::IsNullOrWhiteSpace([string]$n.PrivateEndpointId)
        if ($isOrphan) {
            $idx++
            $unused.Add([PSCustomObject]@{
                SubscriptionName = $SubscriptionName
                SubscriptionId   = $SubscriptionId
                ResourceGroup    = [string]$n.ResourceGroupName
                ResourceName     = [string]$n.Name
                ResourceType     = 'Network Interface'
                Location         = [string]$n.Location
                Details          = ('Private IP: {0} | Has PIP: {1}' -f $(if ($n.PrivateIp) { $n.PrivateIp } else { 'N/A' }), $(if ($n.PublicIpId) { 'Yes' } else { 'No' }))
                AgeDays          = $null
                EstMonthlyCost   = 0.0
                Severity         = 'Low'
                Recommendation   = 'Remove orphaned NIC after verifying it is not held for a planned VM rebuild.'
                ResourceId       = [string]$n.Id
            })
            $findings.Add((New-AuditFinding -FindingId ('UNU-NIC-{0:D4}' -f $idx) -Severity 'Low' -Auditor 'Unused Resource Detector' `
                -Category 'Orphaned NIC' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
                -ResourceGroup $n.ResourceGroupName -ResourceName $n.Name -ResourceType 'Microsoft.Network/networkInterfaces' `
                -ResourceId $n.Id -Issue 'Network Interface is not attached to any VM or Private Endpoint' `
                -Details 'Leftover NICs from deleted VMs add clutter and may retain stale IP/NSG/PIP associations.' `
                -Recommendation 'Delete orphaned NIC if no longer required.'))
        }
    }

    # 4. Orphaned NSGs
    foreach ($g in $Nsgs) {
        if (([int]$g.AttachedSubnetCount -eq 0) -and ([int]$g.AttachedNicCount -eq 0)) {
            $idx++
            $unused.Add([PSCustomObject]@{
                SubscriptionName = $SubscriptionName
                SubscriptionId   = $SubscriptionId
                ResourceGroup    = [string]$g.ResourceGroupName
                ResourceName     = [string]$g.Name
                ResourceType     = 'NSG'
                Location         = [string]$g.Location
                Details          = ('0 subnets, 0 NICs | Custom rules: {0}' -f [int]$g.CustomRuleCount)
                AgeDays          = $null
                EstMonthlyCost   = 0.0
                Severity         = 'Low'
                Recommendation   = 'Attach NSG where intended or remove to reduce configuration sprawl.'
                ResourceId       = [string]$g.Id
            })
            $findings.Add((New-AuditFinding -FindingId ('UNU-NSG-{0:D4}' -f $idx) -Severity 'Low' -Auditor 'Unused Resource Detector' `
                -Category 'Orphaned NSG' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
                -ResourceGroup $g.ResourceGroupName -ResourceName $g.Name -ResourceType 'Microsoft.Network/networkSecurityGroups' `
                -ResourceId $g.Id -Issue 'Network Security Group is not associated with any subnet or NIC' `
                -Details ('Unassociated NSG contains {0} custom security rule(s).' -f [int]$g.CustomRuleCount) `
                -Recommendation 'Confirm whether NSG should be applied to a subnet/NIC; otherwise remove it.'))
        }
    }

    # 5. Stale / Orphaned Snapshots
    foreach ($s in $Snapshots) {
        $ageDays = if ($s.TimeCreated) { [int][Math]::Max(0, ($nowUtc - ([datetime]$s.TimeCreated).ToUniversalTime()).TotalDays) } else { 0 }
        $sourceMissing = $false
        if (-not [string]::IsNullOrWhiteSpace([string]$s.SourceResourceId) -and $ExistingDiskIds.Count -gt 0) {
            if (-not $ExistingDiskIds.ContainsKey(([string]$s.SourceResourceId).ToLowerInvariant())) {
                $sourceMissing = $true
            }
        }
        if ($ageDays -ge $SnapshotAgeDays -or $sourceMissing) {
            $idx++
            $sizeGb = [double]$s.DiskSizeGB
            $est = Get-EstimatedDiskMonthlyCost -SkuName ([string]$s.SkuName) -SizeGb $sizeGb -CostTable $DiskCostTable -IsSnapshot
            $reason = if ($sourceMissing -and $ageDays -ge $SnapshotAgeDays) {
                ('Snapshot is {0} days old and source disk no longer exists ({1} GB).' -f $ageDays, $sizeGb)
            } elseif ($sourceMissing) {
                ('Source disk no longer exists; snapshot retained ({0} days old, {1} GB).' -f $ageDays, $sizeGb)
            } else {
                ('Snapshot is {0} days old (threshold: {1} days, {2} GB).' -f $ageDays, $SnapshotAgeDays, $sizeGb)
            }
            $sev = if ($sourceMissing -or $ageDays -ge ($SnapshotAgeDays * 2)) { 'Medium' } else { 'Low' }
            $unused.Add([PSCustomObject]@{
                SubscriptionName = $SubscriptionName
                SubscriptionId   = $SubscriptionId
                ResourceGroup    = [string]$s.ResourceGroupName
                ResourceName     = [string]$s.Name
                ResourceType     = 'Disk Snapshot'
                Location         = [string]$s.Location
                Details          = ('{0} GB | Age: {1}d | Source missing: {2}' -f $sizeGb, $ageDays, $(if ($sourceMissing) { 'Yes' } else { 'No' }))
                AgeDays          = $ageDays
                EstMonthlyCost   = $est
                Severity         = $sev
                Recommendation   = 'Confirm compliance/retention requirement, then remove stale or orphaned snapshot.'
                ResourceId       = [string]$s.Id
            })
            $findings.Add((New-AuditFinding -FindingId ('UNU-SNP-{0:D4}' -f $idx) -Severity $sev -Auditor 'Unused Resource Detector' `
                -Category 'Stale Snapshot' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
                -ResourceGroup $s.ResourceGroupName -ResourceName $s.Name -ResourceType 'Microsoft.Compute/snapshots' `
                -ResourceId $s.Id -Issue 'Old or orphaned managed disk snapshot' -Details $reason `
                -Recommendation 'Review retention policy and delete snapshots no longer needed for recovery.' -EstMonthlyCost $est))
        }
    }

    # 6. Empty Resource Groups
    foreach ($rg in $ResourceGroups) {
        if ([int]$rg.ResourceCount -eq 0) {
            $idx++
            $unused.Add([PSCustomObject]@{
                SubscriptionName = $SubscriptionName
                SubscriptionId   = $SubscriptionId
                ResourceGroup    = [string]$rg.Name
                ResourceName     = [string]$rg.Name
                ResourceType     = 'Resource Group'
                Location         = [string]$rg.Location
                Details          = '0 resources'
                AgeDays          = $null
                EstMonthlyCost   = 0.0
                Severity         = 'Info'
                Recommendation   = 'Delete empty resource group if no longer reserved for upcoming deployments.'
                ResourceId       = [string]$rg.Id
            })
            $findings.Add((New-AuditFinding -FindingId ('UNU-RG-{0:D4}' -f $idx) -Severity 'Info' -Auditor 'Unused Resource Detector' `
                -Category 'Empty Resource Group' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
                -ResourceGroup $rg.Name -ResourceName $rg.Name -ResourceType 'Microsoft.Resources/resourceGroups' `
                -ResourceId $rg.Id -Issue 'Resource group contains no resources' `
                -Details ('Empty resource group in {0}.' -f $rg.Location) `
                -Recommendation 'Remove empty resource groups to keep governance and RBAC scopes tidy.'))
        }
    }

    # 7. Empty Availability Sets
    foreach ($av in $AvailabilitySets) {
        if ([int]$av.VmCount -eq 0) {
            $idx++
            $unused.Add([PSCustomObject]@{
                SubscriptionName = $SubscriptionName
                SubscriptionId   = $SubscriptionId
                ResourceGroup    = [string]$av.ResourceGroupName
                ResourceName     = [string]$av.Name
                ResourceType     = 'Availability Set'
                Location         = [string]$av.Location
                Details          = '0 virtual machines'
                AgeDays          = $null
                EstMonthlyCost   = 0.0
                Severity         = 'Info'
                Recommendation   = 'Delete empty availability set or migrate workloads to Availability Zones.'
                ResourceId       = [string]$av.Id
            })
            $findings.Add((New-AuditFinding -FindingId ('UNU-AVS-{0:D4}' -f $idx) -Severity 'Info' -Auditor 'Unused Resource Detector' `
                -Category 'Empty Availability Set' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
                -ResourceGroup $av.ResourceGroupName -ResourceName $av.Name -ResourceType 'Microsoft.Compute/availabilitySets' `
                -ResourceId $av.Id -Issue 'Availability Set contains no VMs' `
                -Details 'Empty legacy availability set adds inventory clutter.' `
                -Recommendation 'Delete if unused.'))
        }
    }

    # 8. Unused Load Balancers (empty backend pools)
    foreach ($lb in $LoadBalancers) {
        if ([int]$lb.BackendMemberCount -eq 0) {
            $idx++
            $est = if ($lb.SkuName -eq 'Standard') { 18.25 } else { 0.0 }
            $unused.Add([PSCustomObject]@{
                SubscriptionName = $SubscriptionName
                SubscriptionId   = $SubscriptionId
                ResourceGroup    = [string]$lb.ResourceGroupName
                ResourceName     = [string]$lb.Name
                ResourceType     = 'Load Balancer'
                Location         = [string]$lb.Location
                Details          = ('{0} SKU | {1} backend pool(s), 0 members' -f $lb.SkuName, [int]$lb.BackendPoolCount)
                AgeDays          = $null
                EstMonthlyCost   = $est
                Severity         = 'Medium'
                Recommendation   = 'Verify load balancer is not waiting for active backend deployment; otherwise remove.'
                ResourceId       = [string]$lb.Id
            })
            $findings.Add((New-AuditFinding -FindingId ('UNU-LB-{0:D4}' -f $idx) -Severity 'Medium' -Auditor 'Unused Resource Detector' `
                -Category 'Empty Load Balancer' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
                -ResourceGroup $lb.ResourceGroupName -ResourceName $lb.Name -ResourceType 'Microsoft.Network/loadBalancers' `
                -ResourceId $lb.Id -Issue 'Load Balancer has no backend pool members' `
                -Details ('SKU: {0}, Frontend configs: {1}, Backend pools: {2}, Active members: 0.' -f $lb.SkuName, [int]$lb.FrontendCount, [int]$lb.BackendPoolCount) `
                -Recommendation 'Review service dependencies and remove unused Load Balancers.' -EstMonthlyCost $est))
        }
    }

    # 9. Orphaned Route Tables
    foreach ($rt in $RouteTables) {
        if ([int]$rt.SubnetCount -eq 0) {
            $idx++
            $unused.Add([PSCustomObject]@{
                SubscriptionName = $SubscriptionName
                SubscriptionId   = $SubscriptionId
                ResourceGroup    = [string]$rt.ResourceGroupName
                ResourceName     = [string]$rt.Name
                ResourceType     = 'Route Table'
                Location         = [string]$rt.Location
                Details          = ('0 subnets | Routes: {0}' -f [int]$rt.RouteCount)
                AgeDays          = $null
                EstMonthlyCost   = 0.0
                Severity         = 'Low'
                Recommendation   = 'Remove orphaned Route Table if no longer needed for subnet routing.'
                ResourceId       = [string]$rt.Id
            })
            $findings.Add((New-AuditFinding -FindingId ('UNU-RT-{0:D4}' -f $idx) -Severity 'Low' -Auditor 'Unused Resource Detector' `
                -Category 'Orphaned Route Table' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
                -ResourceGroup $rt.ResourceGroupName -ResourceName $rt.Name -ResourceType 'Microsoft.Network/routeTables' `
                -ResourceId $rt.Id -Issue 'Route Table is not associated with any subnet' `
                -Details ('Contains {0} route(s) and 0 associated subnets.' -f [int]$rt.RouteCount) `
                -Recommendation 'Delete unused Route Table to keep network topology clean.'))
        }
    }

    # 10. Unused NAT Gateways
    foreach ($ng in $NatGateways) {
        if ([int]$ng.SubnetCount -eq 0) {
            $idx++
            $est = 32.85 # USD base hourly NAT Gateway estimate (~$0.045/hr * 730h)
            $unused.Add([PSCustomObject]@{
                SubscriptionName = $SubscriptionName
                SubscriptionId   = $SubscriptionId
                ResourceGroup    = [string]$ng.ResourceGroupName
                ResourceName     = [string]$ng.Name
                ResourceType     = 'NAT Gateway'
                Location         = [string]$ng.Location
                Details          = '0 subnets attached'
                AgeDays          = $null
                EstMonthlyCost   = $est
                Severity         = 'High'
                Recommendation   = 'Unassociated NAT Gateways still bill hourly; delete if unused.'
                ResourceId       = [string]$ng.Id
            })
            $findings.Add((New-AuditFinding -FindingId ('UNU-NAT-{0:D4}' -f $idx) -Severity 'High' -Auditor 'Unused Resource Detector' `
                -Category 'Unused NAT Gateway' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
                -ResourceGroup $ng.ResourceGroupName -ResourceName $ng.Name -ResourceType 'Microsoft.Network/natGateways' `
                -ResourceId $ng.Id -Issue 'NAT Gateway is not attached to any subnet' `
                -Details 'Idle NAT Gateways incur recurring hourly base charges even with zero outbound traffic.' `
                -Recommendation 'Attach to target subnet or remove to eliminate wasted spend.' -EstMonthlyCost $est))
        }
    }

    # 11. Empty App Service Plans
    foreach ($asp in $AppServicePlans) {
        if ([int]$asp.NumberOfSites -eq 0) {
            $idx++
            $tier = if ($asp.Tier) { [string]$asp.Tier } else { 'Unknown' }
            $est = switch ($tier) {
                'Free'          { 0.0 }
                'Shared'        { 9.49 }
                'Basic'         { 13.14 }
                'Standard'      { 73.00 }
                'Premium'       { 146.00 }
                'PremiumV2'     { 146.00 }
                'PremiumV3'     { 241.00 }
                'Isolated'      { 295.00 }
                'IsolatedV2'    { 310.00 }
                default         { 50.00 }
            }
            $sev = if ($est -ge 50) { 'High' } elseif ($est -gt 0) { 'Medium' } else { 'Info' }
            $unused.Add([PSCustomObject]@{
                SubscriptionName = $SubscriptionName
                SubscriptionId   = $SubscriptionId
                ResourceGroup    = [string]$asp.ResourceGroupName
                ResourceName     = [string]$asp.Name
                ResourceType     = 'App Service Plan'
                Location         = [string]$asp.Location
                Details          = ('Tier: {0} | SKU: {1} | 0 apps' -f $tier, $asp.SkuName)
                AgeDays          = $null
                EstMonthlyCost   = $est
                Severity         = $sev
                Recommendation   = 'Delete empty App Service Plan or scale to Free tier if kept for staging.'
                ResourceId       = [string]$asp.Id
            })
            $findings.Add((New-AuditFinding -FindingId ('UNU-ASP-{0:D4}' -f $idx) -Severity $sev -Auditor 'Unused Resource Detector' `
                -Category 'Empty App Service Plan' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
                -ResourceGroup $asp.ResourceGroupName -ResourceName $asp.Name -ResourceType 'Microsoft.Web/serverfarms' `
                -ResourceId $asp.Id -Issue 'App Service Plan hosts zero web or function apps' `
                -Details ('Tier: {0}, SKU: {1}, Sites: 0.' -f $tier, $asp.SkuName) `
                -Recommendation 'Verify no apps are pending deployment, then delete the empty plan.' -EstMonthlyCost $est))
        }
    }

    # 12. Deallocated VMs advisory (still incur disk & static PIP costs)
    foreach ($vm in $VmRecords) {
        if ($vm.PowerState -eq 'deallocated') {
            $idx++
            $totalDiskGb = [double]$vm.OsDiskSizeGB + [double]$vm.DataDiskTotalGB
            $est = Get-EstimatedDiskMonthlyCost -SkuName ([string]$vm.OsDiskSku) -SizeGb $totalDiskGb -CostTable $DiskCostTable
            $unused.Add([PSCustomObject]@{
                SubscriptionName = $SubscriptionName
                SubscriptionId   = $SubscriptionId
                ResourceGroup    = [string]$vm.ResourceGroup
                ResourceName     = [string]$vm.VmName
                ResourceType     = 'Deallocated VM'
                Location         = [string]$vm.Location
                Details          = ('{0} | {1} | Disks: {2} GB' -f $vm.VmSize, $vm.OsType, $totalDiskGb)
                AgeDays          = $null
                EstMonthlyCost   = $est
                Severity         = 'Low'
                Recommendation   = 'Confirm VM is still required; deallocated VMs still bill for managed disks and reserved Public IPs.'
                ResourceId       = [string]$vm.ResourceId
            })
            $findings.Add((New-AuditFinding -FindingId ('UNU-VM-{0:D4}' -f $idx) -Severity 'Low' -Auditor 'Unused Resource Detector' `
                -Category 'Deallocated VM' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
                -ResourceGroup $vm.ResourceGroup -ResourceName $vm.VmName -ResourceType 'Microsoft.Compute/virtualMachines' `
                -ResourceId $vm.ResourceId -Issue 'Deallocated VM still incurs disk storage charges' `
                -Details ('Size: {0}, OS: {1}, Attached disk total: {2} GB.' -f $vm.VmSize, $vm.OsType, $totalDiskGb) `
                -Recommendation 'If retired, snapshot OS/data disks if required and decommission VM + associated resources.' -EstMonthlyCost $est))
        }
    }

    return @{
        UnusedResources = $unused.ToArray()
        Findings        = $findings.ToArray()
    }
}

# ===================================================================================================
# AUDITOR 2: AZURE VM INVENTORY (hygiene findings evaluator)
# ===================================================================================================
function Invoke-VmHygieneEvaluation {
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()][object[]]$VmRecords = @()
    )
    $findings = New-Object System.Collections.Generic.List[object]
    $idx = 0
    foreach ($vm in $VmRecords) {
        if ($vm.IsUnmanagedDisk) {
            $idx++
            $findings.Add((New-AuditFinding -FindingId ('VMI-UMD-{0:D4}' -f $idx) -Severity 'High' -Auditor 'Azure VM Inventory' `
                -Category 'Unmanaged Disk' -SubscriptionName $vm.SubscriptionName -SubscriptionId $vm.SubscriptionId `
                -ResourceGroup $vm.ResourceGroup -ResourceName $vm.VmName -ResourceType 'Microsoft.Compute/virtualMachines' `
                -ResourceId $vm.ResourceId -Issue 'VM uses legacy unmanaged OS disk' `
                -Details 'Unmanaged disks are deprecated by Microsoft and lack modern SLA, RBAC, and encryption features.' `
                -Recommendation 'Migrate VM to Managed Disks before retirement deadlines.' -CisRef 'CIS 7.1'))
        }
        if ($vm.NsgName -eq 'None') {
            $idx++
            $hasPip = ($vm.PublicIps -and $vm.PublicIps -ne 'None')
            $sev = if ($hasPip) { 'Critical' } else { 'Medium' }
            $findings.Add((New-AuditFinding -FindingId ('VMI-NSG-{0:D4}' -f $idx) -Severity $sev -Auditor 'Azure VM Inventory' `
                -Category 'Missing NSG' -SubscriptionName $vm.SubscriptionName -SubscriptionId $vm.SubscriptionId `
                -ResourceGroup $vm.ResourceGroup -ResourceName $vm.VmName -ResourceType 'Microsoft.Compute/virtualMachines' `
                -ResourceId $vm.ResourceId -Issue 'VM network interface and subnet have no NSG attached' `
                -Details ('PowerState: {0} | Public IP: {1} | Subnet: {2}.' -f $vm.PowerState, $vm.PublicIps, $vm.Subnet) `
                -Recommendation 'Attach a least-privilege NSG at the subnet (and/or NIC) level.' -CisRef 'CIS 6.x'))
        }
        if ($vm.PublicIps -and $vm.PublicIps -ne 'None' -and $vm.PowerState -eq 'running') {
            $idx++
            $findings.Add((New-AuditFinding -FindingId ('VMI-PIP-{0:D4}' -f $idx) -Severity 'Medium' -Auditor 'Azure VM Inventory' `
                -Category 'VM Public IP' -SubscriptionName $vm.SubscriptionName -SubscriptionId $vm.SubscriptionId `
                -ResourceGroup $vm.ResourceGroup -ResourceName $vm.VmName -ResourceType 'Microsoft.Compute/virtualMachines' `
                -ResourceId $vm.ResourceId -Issue 'Running VM has a directly attached Public IP' `
                -Details ('Public IP(s): {0}. Direct public IPs expand attack surface.' -f $vm.PublicIps) `
                -Recommendation 'Consider moving behind Azure Bastion, VPN Gateway, Application Gateway, or Front Door.' -CisRef 'CIS 6.x'))
        }
        if ($vm.PowerState -eq 'stopped') {
            $idx++
            $findings.Add((New-AuditFinding -FindingId ('VMI-STP-{0:D4}' -f $idx) -Severity 'Low' -Auditor 'Azure VM Inventory' `
                -Category 'VM Billing State' -SubscriptionName $vm.SubscriptionName -SubscriptionId $vm.SubscriptionId `
                -ResourceGroup $vm.ResourceGroup -ResourceName $vm.VmName -ResourceType 'Microsoft.Compute/virtualMachines' `
                -ResourceId $vm.ResourceId -Issue 'VM is Stopped (not Deallocated) — compute still billed' `
                -Details ('VM {0} ({1}) was shut down inside the OS without deallocating in Azure.' -f $vm.VmName, $vm.VmSize) `
                -Recommendation 'Run Stop-AzVM (without -StayProvisioned) to deallocate compute and stop hourly VM billing.'))
        }
        if ($vm.ManagedIdentity -eq 'None') {
            $idx++
            $findings.Add((New-AuditFinding -FindingId ('VMI-MSI-{0:D4}' -f $idx) -Severity 'Info' -Auditor 'Azure VM Inventory' `
                -Category 'Identity Hygiene' -SubscriptionName $vm.SubscriptionName -SubscriptionId $vm.SubscriptionId `
                -ResourceGroup $vm.ResourceGroup -ResourceName $vm.VmName -ResourceType 'Microsoft.Compute/virtualMachines' `
                -ResourceId $vm.ResourceId -Issue 'VM has no Managed Identity configured' `
                -Details 'Workloads without Managed Identity may fall back to stored secrets or access keys.' `
                -Recommendation 'Enable System-Assigned or User-Assigned Managed Identity for Azure service authentication.'))
        }
        if (-not $vm.BootDiagnosticsEnabled) {
            $idx++
            $findings.Add((New-AuditFinding -FindingId ('VMI-BD-{0:D4}' -f $idx) -Severity 'Info' -Auditor 'Azure VM Inventory' `
                -Category 'Diagnostics' -SubscriptionName $vm.SubscriptionName -SubscriptionId $vm.SubscriptionId `
                -ResourceGroup $vm.ResourceGroup -ResourceName $vm.VmName -ResourceType 'Microsoft.Compute/virtualMachines' `
                -ResourceId $vm.ResourceId -Issue 'Boot diagnostics is disabled' `
                -Details 'Disabling boot diagnostics hampers troubleshooting of boot failures and kernel panics.' `
                -Recommendation 'Enable Boot Diagnostics using a managed storage account.'))
        }
        if (-not $vm.DiskEncryptedHostOrAde) {
            $idx++
            $findings.Add((New-AuditFinding -FindingId ('VMI-ENC-{0:D4}' -f $idx) -Severity 'Low' -Auditor 'Azure VM Inventory' `
                -Category 'Disk Encryption' -SubscriptionName $vm.SubscriptionName -SubscriptionId $vm.SubscriptionId `
                -ResourceGroup $vm.ResourceGroup -ResourceName $vm.VmName -ResourceType 'Microsoft.Compute/virtualMachines' `
                -ResourceId $vm.ResourceId -Issue 'Encryption at host / ADE not detected' `
                -Details 'Default SSE platform encryption protects data at rest, but Encryption at Host adds temp/cache disk protection.' `
                -Recommendation 'Enable Encryption at Host (or Customer-Managed Keys) for sensitive workloads.' -CisRef 'CIS 7.2'))
        }
    }
    return $findings.ToArray()
}

# ===================================================================================================
# AUDITOR 3: AZURE RBAC AUDITOR (pure evaluation)
# ===================================================================================================
function Invoke-RbacEvaluation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$SubscriptionName,
        [Parameter(Mandatory)][string]$SubscriptionId,
        [AllowEmptyCollection()][object[]]$Assignments = @(),
        [AllowEmptyCollection()][object[]]$ResourceLocks = @(),
        [AllowEmptyCollection()][object[]]$ResourceGroupsForGov = @(),
        [hashtable]$PimEligibleMap = @{},
        [string[]]$RequiredTags = @('Owner', 'Environment', 'CostCenter'),
        [hashtable]$CustomRoleRiskMap = @{},
        [hashtable]$PrivilegedRoleCatalog = $script:PrivilegedRbacRoles
    )
    $rows     = New-Object System.Collections.Generic.List[object]
    $findings = New-Object System.Collections.Generic.List[object]
    $ownerCount = 0
    $idx = 0

    foreach ($a in $Assignments) {
        $roleName   = [string]$a.RoleDefinitionName
        $scope      = [string]$a.Scope
        $scopeLevel = Get-RbacScopeLevel -Scope $scope
        $objType    = if ($a.ObjectType) { [string]$a.ObjectType } else { 'Unknown' }
        $signIn     = [string]$a.SignInName
        $dispName   = if ($a.DisplayName) { [string]$a.DisplayName } elseif ($signIn) { $signIn } else { [string]$a.ObjectId }

        $isCustom     = $false
        $riskLevel    = 'Standard'
        $riskReasons  = New-Object System.Collections.Generic.List[string]
        $isExternal   = ($signIn -like '*#EXT#*') -or ($dispName -like '*#EXT#*')
        $isOrphaned   = ($objType -eq 'Unknown') -or ($dispName -eq [string]$a.ObjectId -and [string]::IsNullOrWhiteSpace($signIn))
        $isClassic    = [bool]$a.IsClassicAdmin
        $isBroadScope = ($scopeLevel -in @('Root', 'ManagementGroup', 'Subscription'))

        if ($isClassic) {
            $riskLevel = 'Critical'
            $riskReasons.Add('Classic Subscription Administrator (deprecated)')
        } elseif ($PrivilegedRoleCatalog.ContainsKey($roleName)) {
            $meta = $PrivilegedRoleCatalog[$roleName]
            $riskLevel = $meta.Level
            $riskReasons.Add($meta.Reason)
            if ($roleName -eq 'Owner' -and $scopeLevel -in @('Root', 'ManagementGroup', 'Subscription')) {
                $ownerCount++
            }
        } elseif ($CustomRoleRiskMap.ContainsKey($roleName)) {
            $isCustom = $true
            $cMeta = $CustomRoleRiskMap[$roleName]
            $riskLevel = $cMeta.Level
            $riskReasons.Add($cMeta.Reason)
        }

        if ($isExternal -and $riskLevel -in @('Critical', 'High')) {
            $riskReasons.Add('External/Guest B2B identity')
        }
        if ($isOrphaned) {
            $riskReasons.Add('Orphaned / deleted directory identity')
        }
        if ($objType -eq 'User' -and $riskLevel -in @('Critical', 'High') -and $isBroadScope) {
            $riskReasons.Add('Direct user assignment at broad scope (prefer PIM + Group)')
        }

        if ($objType -eq 'ServicePrincipal' -and $riskLevel -eq 'Critical' -and $isBroadScope) {
            $riskReasons.Add('High-privilege Service Principal / Managed Identity at broad scope')
        }
        $pimKey = ('{0}|{1}|{2}' -f $a.ObjectId, $roleName, $scope).ToLowerInvariant()
        if ($PimEligibleMap.Count -gt 0 -and $riskLevel -in @('Critical', 'High') -and $isBroadScope) {
            if ($PimEligibleMap.ContainsKey($pimKey)) {
                $riskReasons.Add('PIM eligible assignment exists')
            } else {
                $riskReasons.Add('Standing (permanent) — no matching PIM eligible schedule')
            }
        }

        $row = [PSCustomObject]@{
            SubscriptionName   = $SubscriptionName
            SubscriptionId     = $SubscriptionId
            PrincipalName      = $dispName
            SignInName         = $signIn
            ObjectType         = $objType
            ObjectId           = [string]$a.ObjectId
            RoleName           = $roleName
            IsCustomRole       = $isCustom
            RiskLevel          = $riskLevel
            ScopeLevel         = $scopeLevel
            Scope              = $scope
            IsExternal         = $isExternal
            IsOrphaned         = $isOrphaned
            IsClassicAdmin     = $isClassic
            Flags              = ($riskReasons -join '; ')
            AssignmentId       = [string]$a.RoleAssignmentId
        }
        $rows.Add($row)

        if ($isOrphaned) {
            $idx++
            $findings.Add((New-AuditFinding -FindingId ('RBAC-ORP-{0:D4}' -f $idx) -Severity 'Medium' -Auditor 'Azure RBAC Auditor' `
                -Category 'Orphaned Assignment' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
                -ResourceGroup (Get-ResourceGroupFromId $scope) -ResourceName $dispName -ResourceType 'Microsoft.Authorization/roleAssignments' `
                -ResourceId ([string]$a.RoleAssignmentId) -Issue ('Orphaned RBAC assignment for deleted identity ({0})' -f $roleName) `
                -Details ('ObjectId: {0} | Scope: {1} ({2}).' -f $a.ObjectId, $scope, $scopeLevel) `
                -Recommendation 'Remove orphaned role assignments to maintain clean access governance.' -CisRef 'CIS 1.x'))
        }

        if ($isClassic) {
            $idx++
            $findings.Add((New-AuditFinding -FindingId ('RBAC-CLS-{0:D4}' -f $idx) -Severity 'Critical' -Auditor 'Azure RBAC Auditor' `
                -Category 'Classic Administrator' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
                -ResourceName $dispName -ResourceType 'Microsoft.Authorization/classicAdministrators' `
                -ResourceId ([string]$a.RoleAssignmentId) -Issue ('Deprecated Classic Administrator detected: {0}' -f $roleName) `
                -Details ('Account {0} holds legacy Classic Co-Admin/Service Admin rights.' -f $dispName) `
                -Recommendation 'Migrate to Azure RBAC with least-privilege roles and remove Classic Administrator access.' -CisRef 'CIS 1.x'))
        } elseif ($riskLevel -eq 'Critical' -and $isBroadScope) {
            $idx++
            $sev = if ($isExternal -or $roleName -eq 'Owner') { 'Critical' } else { 'High' }
            $findings.Add((New-AuditFinding -FindingId ('RBAC-PRI-{0:D4}' -f $idx) -Severity $sev -Auditor 'Azure RBAC Auditor' `
                -Category 'Privileged Access' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
                -ResourceName $dispName -ResourceType ('RBAC:{0}' -f $objType) `
                -ResourceId ([string]$a.RoleAssignmentId) -Issue ('{0} assigned "{1}" at {2} scope' -f $objType, $roleName, $scopeLevel) `
                -Details ('Principal: {0} ({1}) | Scope: {2} | Flags: {3}' -f $dispName, $signIn, $scope, ($riskReasons -join '; ')) `
                -Recommendation 'Move standing privileged access to Entra ID PIM eligible roles scoped to resource groups/groups.' -CisRef 'CIS 1.23'))
        } elseif ($riskLevel -eq 'High' -and $isBroadScope -and ($objType -eq 'User' -or $isExternal -or $isCustom)) {
            $idx++
            $findings.Add((New-AuditFinding -FindingId ('RBAC-HGH-{0:D4}' -f $idx) -Severity 'High' -Auditor 'Azure RBAC Auditor' `
                -Category 'Broad High-Privilege Role' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
                -ResourceName $dispName -ResourceType ('RBAC:{0}' -f $objType) `
                -ResourceId ([string]$a.RoleAssignmentId) -Issue ('{0} assigned "{1}" at {2} scope' -f $objType, $roleName, $scopeLevel) `
                -Details ('Principal: {0} | Flags: {1}' -f $dispName, ($riskReasons -join '; ')) `
                -Recommendation 'Prefer group-based RBAC, narrower scopes, and PIM just-in-time elevation.'))
        } elseif ($isExternal -and $riskLevel -in @('Medium', 'High', 'Critical')) {
            $idx++
            $findings.Add((New-AuditFinding -FindingId ('RBAC-EXT-{0:D4}' -f $idx) -Severity 'High' -Auditor 'Azure RBAC Auditor' `
                -Category 'External Privileged Access' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
                -ResourceName $dispName -ResourceType 'RBAC:GuestUser' `
                -ResourceId ([string]$a.RoleAssignmentId) -Issue ('External guest holds "{0}" role' -f $roleName) `
                -Details ('Guest account: {0} | Scope: {1}' -f $signIn, $scope) `
                -Recommendation 'Conduct regular access reviews and confirm business justification for guest privileges.'))
        }
    }

    if ($ownerCount -gt 3) {
        $idx++
        $findings.Add((New-AuditFinding -FindingId ('RBAC-OWN-{0:D4}' -f $idx) -Severity 'High' -Auditor 'Azure RBAC Auditor' `
            -Category 'Excessive Owners' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
            -ResourceName $SubscriptionName -ResourceType 'Microsoft.Resources/subscriptions' `
            -ResourceId ('/subscriptions/{0}' -f $SubscriptionId) `
            -Issue ('Subscription has {0} Owners (recommended max: 3)' -f $ownerCount) `
            -Details 'Excessive standing Owner assignments increase blast radius from compromised accounts.' `
            -Recommendation 'Reduce permanent Owners to <= 3 break-glass/lead admins; transition others to PIM or Contributor.' -CisRef 'CIS 1.x'))
    }

    # Governance: Missing CanNotDelete Resource Locks on Production-named/tagged Resource Groups
    $lockedRgSet = @{}
    foreach ($lk in $ResourceLocks) {
        if ($lk.Level -in @('CanNotDelete', 'ReadOnly')) {
            if ($lk.ResourceGroupName) { $lockedRgSet[([string]$lk.ResourceGroupName).ToLowerInvariant()] = $true }
            if ($lk.Scope -match '^/subscriptions/[^/]+/?$') { $lockedRgSet['__SUB__'] = $true }
        }
    }
    foreach ($rgGov in $ResourceGroupsForGov) {
        $rgName = [string]$rgGov.Name
        $tags   = $rgGov.Tags
        $isProd = ($rgName -match '(^|[-_])(prod|prd)([-_]|$)') -or ($tags -and $tags['Environment'] -match '^(prod|production)$')
        if ($isProd -and -not $lockedRgSet.ContainsKey('__SUB__') -and -not $lockedRgSet.ContainsKey($rgName.ToLowerInvariant())) {
            $idx++
            $findings.Add((New-AuditFinding -FindingId ('GOV-LCK-{0:D4}' -f $idx) -Severity 'Medium' -Auditor 'Azure RBAC Auditor' `
                -Category 'Missing Resource Lock' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
                -ResourceGroup $rgName -ResourceName $rgName -ResourceType 'Microsoft.Resources/resourceGroups' `
                -ResourceId ([string]$rgGov.Id) `
                -Issue 'Production resource group has no CanNotDelete or ReadOnly lock' `
                -Details 'Without a management lock, privileged users or automation could accidentally delete production resources.' `
                -Recommendation 'Apply a CanNotDelete management lock on critical production resource groups.' -CisRef 'CIS 1.x'))
        }

        if ($RequiredTags -and $RequiredTags.Count -gt 0) {
            $missingTags = New-Object System.Collections.Generic.List[string]
            foreach ($rt in $RequiredTags) {
                $hasTag = $false
                if ($tags) {
                    foreach ($k in $tags.Keys) {
                        if ($k -ieq $rt -and -not [string]::IsNullOrWhiteSpace([string]$tags[$k])) { $hasTag = $true; break }
                    }
                }
                if (-not $hasTag) { $missingTags.Add($rt) }
            }
            if ($missingTags.Count -gt 0) {
                $idx++
                $findings.Add((New-AuditFinding -FindingId ('GOV-TAG-{0:D4}' -f $idx) -Severity 'Low' -Auditor 'Azure RBAC Auditor' `
                    -Category 'Missing FinOps Tags' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
                    -ResourceGroup $rgName -ResourceName $rgName -ResourceType 'Microsoft.Resources/resourceGroups' `
                    -ResourceId ([string]$rgGov.Id) `
                    -Issue ('Resource group missing required tag(s): {0}' -f ($missingTags -join ', ')) `
                    -Details 'Required governance/chargeback tags help identify resource owners and cost centers.' `
                    -Recommendation ('Apply tags ({0}) and enforce via Azure Policy.' -f ($RequiredTags -join ', '))))
            }
        }
    }

    return @{
        Assignments = $rows.ToArray()
        Findings    = $findings.ToArray()
        OwnerCount  = $ownerCount
    }
}

# ===================================================================================================
# AUDITOR 4: PUBLIC EXPOSURE AUDITOR (Public IPs + NSG Port-Range Rule Engine)
# ===================================================================================================
function Invoke-PublicExposureEvaluation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$SubscriptionName,
        [Parameter(Mandatory)][string]$SubscriptionId,
        [AllowEmptyCollection()][object[]]$PublicIps = @(),
        [AllowEmptyCollection()][object[]]$NsgRules = @(),
        [AllowEmptyCollection()][object[]]$Nsgs = @(),
        [AllowEmptyCollection()][object[]]$ExposedNicsWithoutNsg = @(),
        [AllowEmptyCollection()][object[]]$PaasExposures = @(),
        [hashtable]$SensitivePorts = @{} # unused placeholder kept optional; uses $script:SensitivePorts array
    )
    $riskyRules = New-Object System.Collections.Generic.List[object]
    $findings   = New-Object System.Collections.Generic.List[object]
    $idx        = 0
    $portCatalog = $script:SensitivePorts

    # 1. Public IP posture checks (Basic SKU, Dynamic, Unattached)
    foreach ($p in $PublicIps) {
        if ($p.SkuName -eq 'Basic') {
            $idx++
            $findings.Add((New-AuditFinding -FindingId ('PUB-PIP-{0:D4}' -f $idx) -Severity 'Medium' -Auditor 'Public Exposure Auditor' `
                -Category 'Basic Public IP' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
                -ResourceGroup $p.ResourceGroupName -ResourceName $p.Name -ResourceType 'Microsoft.Network/publicIPAddresses' `
                -ResourceId $p.Id -Issue 'Public IP uses retiring Basic SKU (open-by-default security model)' `
                -Details ('IP: {0} | Allocation: {1} | Associated To: {2}. Basic SKU IPs are retired September 2025.' -f $p.IpAddress, $p.AllocationMethod, $p.AssociatedTo) `
                -Recommendation 'Upgrade to Standard SKU Public IP (closed-by-default; requires explicit NSG rules).'))
        }
    }

    # 2. Public-IP NICs with no NSG attached
    foreach ($nic in $ExposedNicsWithoutNsg) {
        $idx++
        $findings.Add((New-AuditFinding -FindingId ('PUB-NONSG-{0:D4}' -f $idx) -Severity 'Critical' -Auditor 'Public Exposure Auditor' `
            -Category 'Unprotected Public NIC' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
            -ResourceGroup $nic.ResourceGroupName -ResourceName $nic.Name -ResourceType 'Microsoft.Network/networkInterfaces' `
            -ResourceId $nic.Id -Issue 'NIC with Public IP has no NSG on either NIC or Subnet' `
            -Details ('Private IP: {0} | Public IP: {1} | VM: {2}.' -f $nic.PrivateIp, $nic.PublicIpAddress, $nic.VmName) `
            -Recommendation 'Immediately attach a restrictive NSG blocking all inbound traffic except required ports.' -CisRef 'CIS 6.x'))
    }

    # 3. NSG Rule Deep Analysis (proper port range expansion + effective exposure awareness)
    $nsgAttachmentMap = @{}
    foreach ($g in $Nsgs) {
        $attached = ([int]$g.AttachedSubnetCount -gt 0 -or [int]$g.AttachedNicCount -gt 0)
        $hasPip   = [bool]$g.HasPublicIp
        $nsgAttachmentMap[([string]$g.Id).ToLowerInvariant()] = @{
            Attached    = $attached
            HasPublicIp = $hasPip
            TargetLabel = [string]$g.AttachedToSummary
        }
    }

    # Pre-index inbound Internet/Any DENY rules per NSG for priority-shadowing detection
    $denyRulesByNsg = @{}
    foreach ($dr in $NsgRules) {
        if ($dr.Access -ne 'Deny' -or $dr.Direction -ne 'Inbound') { continue }
        if (-not (Test-AuditSourceIsInternet -SourcePrefix $dr.SourceAddressPrefix -SourcePrefixes $dr.SourceAddressPrefixes)) { continue }
        $nk = ([string]$dr.NsgId).ToLowerInvariant()
        if (-not $denyRulesByNsg.ContainsKey($nk)) { $denyRulesByNsg[$nk] = New-Object System.Collections.Generic.List[object] }
        $denyRulesByNsg[$nk].Add([PSCustomObject]@{
            RuleName = [string]$dr.RuleName
            Priority = [int]$dr.Priority
            Protocol = [string]$dr.Protocol
            Ranges   = @(ConvertTo-AuditPortRanges -SingleRange $dr.DestinationPortRange -MultiRanges $dr.DestinationPortRanges)
        })
    }

    foreach ($r in ($NsgRules | Sort-Object NsgId, Priority)) {
        if ($r.Access -ne 'Allow' -or $r.Direction -ne 'Inbound') { continue }
        $isInternet = Test-AuditSourceIsInternet -SourcePrefix $r.SourceAddressPrefix -SourcePrefixes $r.SourceAddressPrefixes
        if (-not $isInternet) { continue }

        $nsgKey = ([string]$r.NsgId).ToLowerInvariant()
        $attachInfo = if ($nsgAttachmentMap.ContainsKey($nsgKey)) {
            $nsgAttachmentMap[$nsgKey]
        } else {
            @{ Attached = [bool]$r.IsAttached; HasPublicIp = [bool]$r.HasPublicIp; TargetLabel = [string]$r.AttachedToSummary }
        }

        $portRanges = @(ConvertTo-AuditPortRanges -SingleRange $r.DestinationPortRange -MultiRanges $r.DestinationPortRanges)
        $proto      = [string]$r.Protocol
        $ruleSev    = 'Low'
        $matchedServices = New-Object System.Collections.Generic.List[string]
        $bestCis    = 'CIS 6.x'
        $isAnyPort  = $false
        $wideSpan   = 0

        # Check if a higher-priority (lower number) inbound Deny rule shadows every port range of this Allow rule
        $shadowedBy = ''
        if ($denyRulesByNsg.ContainsKey($nsgKey) -and $portRanges.Count -gt 0) {
            foreach ($deny in ($denyRulesByNsg[$nsgKey] | Sort-Object Priority)) {
                if ($deny.Priority -ge [int]$r.Priority) { continue }
                $protoMatch = ($deny.Protocol -eq '*') -or ($deny.Protocol -ieq $proto)
                if (-not $protoMatch) { continue }
                $allCovered = $true
                foreach ($apr in $portRanges) {
                    $covered = $false
                    foreach ($dpr in $deny.Ranges) {
                        if ($dpr.IsWildcard -or ($apr.Start -ge $dpr.Start -and $apr.End -le $dpr.End)) {
                            $covered = $true; break
                        }
                    }
                    if (-not $covered) { $allCovered = $false; break }
                }
                if ($allCovered) {
                    $shadowedBy = ('{0} (Prio {1})' -f $deny.RuleName, $deny.Priority)
                    break
                }
            }
        }

        foreach ($pr in $portRanges) {
            if ($pr.IsWildcard) {
                $isAnyPort = $true
                $ruleSev = 'Critical'
                $matchedServices.Add('ALL PORTS (*)')
                break
            }
            $span = ($pr.End - $pr.Start) + 1
            if ($span -gt $wideSpan) { $wideSpan = $span }

            foreach ($sp in $portCatalog) {
                if ($sp.Port -ge $pr.Start -and $sp.Port -le $pr.End) {
                    $label = ('{0} ({1})' -f $sp.Name, $sp.Port)
                    if (-not $matchedServices.Contains($label)) {
                        $matchedServices.Add($label)
                    }
                    if ((Get-AuditSeverityRank $sp.Severity) -gt (Get-AuditSeverityRank $ruleSev)) {
                        $ruleSev = $sp.Severity
                        $bestCis = $sp.CisRef
                    }
                }
            }
        }

        if ($matchedServices.Count -eq 0 -and $wideSpan -ge 100) {
            $ruleSev = 'High'
            $matchedServices.Add(('Wide range ({0} ports)' -f $wideSpan))
        } elseif ($matchedServices.Count -eq 0 -and $proto -eq '*') {
            $ruleSev = 'High'
            $matchedServices.Add('All protocols')
        }

        # Flag only risky rules (sensitive port, wildcard, any protocol, or wide port range >= 100)
        if ($matchedServices.Count -eq 0) { continue }

        # Adjust severity based on shadowing and effective exposure
        $effectiveSev = $ruleSev
        $exposureLabel = if ($shadowedBy) {
            $effectiveSev = 'Info'
            ('Shadowed by Deny: {0}' -f $shadowedBy)
        } elseif (-not $attachInfo.Attached) {
            if ($effectiveSev -eq 'Critical') { $effectiveSev = 'Medium' }
            elseif ($effectiveSev -eq 'High') { $effectiveSev = 'Low' }
            'Unattached NSG'
        } elseif ($attachInfo.HasPublicIp) {
            'Internet-Facing (Public IP)'
        } else {
            if ($effectiveSev -eq 'Critical') { $effectiveSev = 'High' }
            'Attached (No direct PIP detected)'
        }

        $srcDisplay = if ($r.SourceAddressPrefixes -and $r.SourceAddressPrefixes.Count -gt 0) {
            ($r.SourceAddressPrefixes -join ', ')
        } else {
            [string]$r.SourceAddressPrefix
        }
        $dstDisplay = ($portRanges | ForEach-Object { $_.Label }) -join ', '
        $svcDisplay = $matchedServices -join ', '

        $riskyRules.Add([PSCustomObject]@{
            SubscriptionName = $SubscriptionName
            SubscriptionId   = $SubscriptionId
            ResourceGroup    = [string]$r.ResourceGroupName
            NsgName          = [string]$r.NsgName
            RuleName         = [string]$r.RuleName
            Priority         = [int]$r.Priority
            Protocol         = $proto
            Source           = $srcDisplay
            DestinationPorts = $dstDisplay
            ExposedServices  = $svcDisplay
            ExposureState    = $exposureLabel
            AttachedTo       = $attachInfo.TargetLabel
            Severity         = $effectiveSev
            CisRef           = $bestCis
            NsgId            = [string]$r.NsgId
        })

        $idx++
        $issueText = if ($isAnyPort) {
            'NSG allows ALL inbound ports from Internet/Any'
        } else {
            ('NSG exposes {0} to Internet/Any' -f $svcDisplay)
        }
        $findings.Add((New-AuditFinding -FindingId ('PUB-NSG-{0:D4}' -f $idx) -Severity $effectiveSev -Auditor 'Public Exposure Auditor' `
            -Category 'Risky NSG Rule' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
            -ResourceGroup $r.ResourceGroupName -ResourceName ('{0} / {1}' -f $r.NsgName, $r.RuleName) `
            -ResourceType 'Microsoft.Network/networkSecurityGroups/securityRules' -ResourceId $r.NsgId `
            -Issue $issueText `
            -Details ('Priority: {0} | Proto: {1} | Src: {2} | Dst Ports: {3} | Exposure: {4} | Target: {5}' -f $r.Priority, $proto, $srcDisplay, $dstDisplay, $exposureLabel, $attachInfo.TargetLabel) `
            -Recommendation 'Restrict source IP to trusted corporate CIDR / VPN, or use Azure Bastion / Private Endpoints / JIT VM Access.' `
            -CisRef $bestCis))
    }

    # 4. Supplementary PaaS Public Network Access findings
    foreach ($paas in $PaasExposures) {
        $idx++
        $findings.Add((New-AuditFinding -FindingId ('PUB-PAAS-{0:D4}' -f $idx) -Severity $paas.Severity -Auditor 'Public Exposure Auditor' `
            -Category $paas.Category -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
            -ResourceGroup $paas.ResourceGroupName -ResourceName $paas.Name -ResourceType $paas.ResourceType `
            -ResourceId $paas.Id -Issue $paas.Issue -Details $paas.Details `
            -Recommendation $paas.Recommendation -CisRef $paas.CisRef))
    }

    return @{
        RiskyNsgRules = $riskyRules.ToArray()
        Findings      = $findings.ToArray()
    }
}

# ===================================================================================================
# AUDITOR 5: STORAGE SECURITY AUDITOR (pure evaluation)
# ===================================================================================================
function Invoke-StorageSecurityEvaluation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$SubscriptionName,
        [Parameter(Mandatory)][string]$SubscriptionId,
        [AllowEmptyCollection()][object[]]$StorageAccounts = @()
    )
    $rows     = New-Object System.Collections.Generic.List[object]
    $findings = New-Object System.Collections.Generic.List[object]
    $idx      = 0

    foreach ($sa in $StorageAccounts) {
        $issues = New-Object System.Collections.Generic.List[string]
        $saState = @{ Worst = 'Info' }
        $bump = {
            param([string]$NewSev)
            if ((Get-AuditSeverityRank $NewSev) -gt (Get-AuditSeverityRank $saState.Worst)) { $saState.Worst = $NewSev }
        }

        $httpsOnly     = [bool]$sa.EnableHttpsTrafficOnly
        $minTls        = if ($sa.MinimumTlsVersion) { [string]$sa.MinimumTlsVersion } else { 'TLS1_0' }
        $blobPublic    = [bool]$sa.AllowBlobPublicAccess
        $pubContainers = if ($null -ne $sa.PublicContainerNames) { @($sa.PublicContainerNames) } else { @() }
        $pubContStatus = if ($sa.ContainerCheckStatus) { [string]$sa.ContainerCheckStatus } else { 'Checked' }
        $sharedKey     = if ($null -eq $sa.AllowSharedKeyAccess) { $true } else { [bool]$sa.AllowSharedKeyAccess }
        $defaultOAuth  = [bool]$sa.DefaultToOAuthAuthentication
        $netDefault    = if ($sa.NetworkDefaultAction) { [string]$sa.NetworkDefaultAction } else { 'Allow' }
        $pubNetAccess  = if ($sa.PublicNetworkAccess) { [string]$sa.PublicNetworkAccess } else { 'Enabled' }
        $peCount       = [int]$sa.PrivateEndpointCount
        $xTenantRep    = [bool]$sa.AllowCrossTenantReplication
        $infraEnc      = [bool]$sa.RequireInfrastructureEncryption
        $keySource     = if ($sa.KeySource) { [string]$sa.KeySource } else { 'Microsoft.Storage' }
        $softDelete    = if ($null -eq $sa.BlobSoftDeleteEnabled) { 'Unknown' } elseif ($sa.BlobSoftDeleteEnabled) { 'Enabled' } else { 'Disabled' }
        $versioning    = if ($null -eq $sa.BlobVersioningEnabled) { 'Unknown' } elseif ($sa.BlobVersioningEnabled) { 'Enabled' } else { 'Disabled' }
        $sftpEnabled   = [bool]$sa.IsSftpEnabled
        $nfsEnabled    = [bool]$sa.IsNfsV3Enabled
        $hasWildcardIp = [bool]$sa.HasWildcardIpRule

        # Check 1: HTTPS Only
        if (-not $httpsOnly) {
            $issues.Add('HTTPS not enforced')
            & $bump 'High'
            $idx++
            $findings.Add((New-AuditFinding -FindingId ('STG-TLS-{0:D4}' -f $idx) -Severity 'High' -Auditor 'Storage Security Auditor' `
                -Category 'Insecure Transfer' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
                -ResourceGroup $sa.ResourceGroupName -ResourceName $sa.Name -ResourceType 'Microsoft.Storage/storageAccounts' `
                -ResourceId $sa.Id -Issue 'Storage account allows unencrypted HTTP traffic' `
                -Details 'EnableHttpsTrafficOnly is set to false.' `
                -Recommendation 'Set EnableHttpsTrafficOnly = $true to enforce TLS for all requests.' -CisRef 'CIS 3.1'))
        }

        # Check 2: Minimum TLS Version
        if ($minTls -notin @('TLS1_2', 'TLS1_3')) {
            $issues.Add(('Legacy TLS ({0})' -f $minTls))
            & $bump 'High'
            $idx++
            $findings.Add((New-AuditFinding -FindingId ('STG-MIN-{0:D4}' -f $idx) -Severity 'High' -Auditor 'Storage Security Auditor' `
                -Category 'Weak TLS' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
                -ResourceGroup $sa.ResourceGroupName -ResourceName $sa.Name -ResourceType 'Microsoft.Storage/storageAccounts' `
                -ResourceId $sa.Id -Issue ('Minimum TLS version is {0} (below TLS 1.2)' -f $minTls) `
                -Details 'TLS 1.0 and 1.1 are deprecated and vulnerable to protocol downgrade attacks.' `
                -Recommendation 'Set MinimumTlsVersion to TLS1_2 (or higher).' -CisRef 'CIS 3.15'))
        }

        # Check 3: Anonymous / Public Blob Access
        if ($pubContainers.Count -gt 0) {
            $issues.Add(('{0} anonymous container(s)' -f $pubContainers.Count))
            & $bump 'Critical'
            $idx++
            $findings.Add((New-AuditFinding -FindingId ('STG-PUBC-{0:D4}' -f $idx) -Severity 'Critical' -Auditor 'Storage Security Auditor' `
                -Category 'Public Container' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
                -ResourceGroup $sa.ResourceGroupName -ResourceName $sa.Name -ResourceType 'Microsoft.Storage/storageAccounts' `
                -ResourceId $sa.Id -Issue ('Storage account exposes {0} publicly readable container(s)' -f $pubContainers.Count) `
                -Details ('Public container(s): {0}. Anonymous internet users can read blobs without authentication.' -f ($pubContainers -join ', ')) `
                -Recommendation 'Switch container public access level to Off/Private unless explicitly intended for public static assets.' -CisRef 'CIS 3.7'))
        } elseif ($blobPublic) {
            $issues.Add('Blob public access enabled')
            & $bump 'High'
            $idx++
            $findings.Add((New-AuditFinding -FindingId ('STG-PUBA-{0:D4}' -f $idx) -Severity 'High' -Auditor 'Storage Security Auditor' `
                -Category 'Public Blob Setting' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
                -ResourceGroup $sa.ResourceGroupName -ResourceName $sa.Name -ResourceType 'Microsoft.Storage/storageAccounts' `
                -ResourceId $sa.Id -Issue 'AllowBlobPublicAccess is enabled at account level' `
                -Details ('Anonymous container check: {0}. Even without current public containers, future containers can be exposed.' -f $pubContStatus) `
                -Recommendation 'Disable AllowBlobPublicAccess unless anonymous access is explicitly required.' -CisRef 'CIS 3.12'))
        }

        # Check 4: Network Firewall / Public Network Access
        if ($pubNetAccess -ne 'Disabled' -and ($netDefault -eq 'Allow' -or $hasWildcardIp)) {
            $sev = if ($blobPublic -or $pubContainers.Count -gt 0) { 'Critical' } else { 'High' }
            $issues.Add('Open network access')
            & $bump $sev
            $idx++
            $detailMsg = if ($hasWildcardIp) {
                'Storage firewall contains an overly permissive wildcard IP rule (0.0.0.0/0).'
            } else {
                ('PublicNetworkAccess={0}, NetworkRuleSet.DefaultAction=Allow, PrivateEndpoints={1}.' -f $pubNetAccess, $peCount)
            }
            $findings.Add((New-AuditFinding -FindingId ('STG-NET-{0:D4}' -f $idx) -Severity $sev -Auditor 'Storage Security Auditor' `
                -Category 'Network Exposure' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
                -ResourceGroup $sa.ResourceGroupName -ResourceName $sa.Name -ResourceType 'Microsoft.Storage/storageAccounts' `
                -ResourceId $sa.Id -Issue 'Storage account firewall allows access from all networks' `
                -Details $detailMsg `
                -Recommendation 'Change DefaultAction to Deny, restrict to trusted VNets/IPs, or use Private Endpoints.' -CisRef 'CIS 3.8'))
        }

        # Check 5: Shared Key Access
        if ($sharedKey) {
            $issues.Add('Shared Key allowed')
            & $bump 'Medium'
            $idx++
            $findings.Add((New-AuditFinding -FindingId ('STG-KEY-{0:D4}' -f $idx) -Severity 'Medium' -Auditor 'Storage Security Auditor' `
                -Category 'Shared Key Access' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
                -ResourceGroup $sa.ResourceGroupName -ResourceName $sa.Name -ResourceType 'Microsoft.Storage/storageAccounts' `
                -ResourceId $sa.Id -Issue 'Storage account allows Shared Key (account key) authorization' `
                -Details 'Shared Keys grant broad data-plane access without Entra ID identity auditing or conditional access.' `
                -Recommendation 'Migrate workloads to Entra ID RBAC / Managed Identity, then disable AllowSharedKeyAccess.' -CisRef 'CIS 3.x'))
        }

        # Check 6: Cross-tenant replication
        if ($xTenantRep) {
            $issues.Add('Cross-tenant replication')
            & $bump 'Medium'
            $idx++
            $findings.Add((New-AuditFinding -FindingId ('STG-XTR-{0:D4}' -f $idx) -Severity 'Medium' -Auditor 'Storage Security Auditor' `
                -Category 'Data Exfiltration Risk' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
                -ResourceGroup $sa.ResourceGroupName -ResourceName $sa.Name -ResourceType 'Microsoft.Storage/storageAccounts' `
                -ResourceId $sa.Id -Issue 'Cross-tenant object replication is allowed' `
                -Details 'Allows authorized principals to configure replication to storage accounts in external Entra tenants.' `
                -Recommendation 'Set AllowCrossTenantReplication = $false unless explicitly required.' -CisRef 'CIS 3.x'))
        }

        # Check 7: Legacy StorageV1
        if ($sa.Kind -eq 'Storage') {
            $issues.Add('Legacy Storage v1')
            & $bump 'Low'
            $idx++
            $findings.Add((New-AuditFinding -FindingId ('STG-KND-{0:D4}' -f $idx) -Severity 'Low' -Auditor 'Storage Security Auditor' `
                -Category 'Legacy Account' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
                -ResourceGroup $sa.ResourceGroupName -ResourceName $sa.Name -ResourceType 'Microsoft.Storage/storageAccounts' `
                -ResourceId $sa.Id -Issue 'Legacy General-Purpose v1 (Storage) account' `
                -Details 'GPv1 accounts lack modern security features, lifecycle policies, and tiers.' `
                -Recommendation 'Upgrade account kind to StorageV2.' -CisRef 'CIS 3.x'))
        }

        # Check 8: Soft delete / Versioning
        if ($softDelete -eq 'Disabled') {
            $issues.Add('Soft delete disabled')
            & $bump 'Medium'
            $idx++
            $findings.Add((New-AuditFinding -FindingId ('STG-SFT-{0:D4}' -f $idx) -Severity 'Medium' -Auditor 'Storage Security Auditor' `
                -Category 'Data Protection' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
                -ResourceGroup $sa.ResourceGroupName -ResourceName $sa.Name -ResourceType 'Microsoft.Storage/storageAccounts' `
                -ResourceId $sa.Id -Issue 'Blob soft delete is disabled' `
                -Details 'Accidental or malicious blob deletion cannot be recovered without soft delete or backups.' `
                -Recommendation 'Enable Blob Soft Delete (recommended >= 7-14 days) and Container Soft Delete.' -CisRef 'CIS 3.9'))
        }

        # Check 9: SFTP / NFSv3 notice
        if ($sftpEnabled -or $nfsEnabled) {
            $protos = @()
            if ($sftpEnabled) { $protos += 'SFTP' }
            if ($nfsEnabled)  { $protos += 'NFSv3' }
            $issues.Add(($protos -join '/') + ' enabled')
            & $bump 'Low'
            $idx++
            $findings.Add((New-AuditFinding -FindingId ('STG-PRT-{0:D4}' -f $idx) -Severity 'Low' -Auditor 'Storage Security Auditor' `
                -Category 'Protocol Surface' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
                -ResourceGroup $sa.ResourceGroupName -ResourceName $sa.Name -ResourceType 'Microsoft.Storage/storageAccounts' `
                -ResourceId $sa.Id -Issue ('Additional file protocol(s) enabled: {0}' -f ($protos -join ', ')) `
                -Details 'Ensure network firewall rules restrict access to authorized clients only.' `
                -Recommendation 'Disable SFTP/NFSv3 if not actively used, or restrict strictly via VNet/Private Endpoint.'))
        }

        # Check 10: CORS wildcard '*' on Blob Service
        if ([bool]$sa.HasWildcardCors) {
            $issues.Add('CORS wildcard (*)')
            & $bump 'Medium'
            $idx++
            $findings.Add((New-AuditFinding -FindingId ('STG-CRS-{0:D4}' -f $idx) -Severity 'Medium' -Auditor 'Storage Security Auditor' `
                -Category 'Permissive CORS' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
                -ResourceGroup $sa.ResourceGroupName -ResourceName $sa.Name -ResourceType 'Microsoft.Storage/storageAccounts' `
                -ResourceId $sa.Id -Issue 'Blob service CORS rule allows wildcard origin (*)' `
                -Details 'Wildcard CORS origins permit any website to issue cross-origin requests to storage blobs.' `
                -Recommendation 'Restrict AllowedOrigins to explicit trusted application domains.' -CisRef 'CIS 3.x'))
        }

        # Check 11: Missing SAS expiration policy
        if ($null -ne $sa.HasSasExpirationPolicy -and -not [bool]$sa.HasSasExpirationPolicy) {
            $issues.Add('No SAS expiry policy')
            & $bump 'Low'
            $idx++
            $findings.Add((New-AuditFinding -FindingId ('STG-SAS-{0:D4}' -f $idx) -Severity 'Low' -Auditor 'Storage Security Auditor' `
                -Category 'SAS Policy' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
                -ResourceGroup $sa.ResourceGroupName -ResourceName $sa.Name -ResourceType 'Microsoft.Storage/storageAccounts' `
                -ResourceId $sa.Id -Issue 'Storage account has no SAS expiration policy configured' `
                -Details 'Without a SAS expiration policy, overly long-lived or permanent SAS tokens may be issued.' `
                -Recommendation 'Configure SasPolicy.SasExpirationPeriod (e.g., 7-30 days) or move to Entra ID RBAC.' -CisRef 'CIS 3.x'))
        }

        # Check 12: Customer-Managed Key advisory
        if ($keySource -ne 'Microsoft.Keyvault') {
            $findings.Add((New-AuditFinding -FindingId ('STG-CMK-{0:D4}' -f (++$idx)) -Severity 'Info' -Auditor 'Storage Security Auditor' `
                -Category 'Encryption' -SubscriptionName $SubscriptionName -SubscriptionId $SubscriptionId `
                -ResourceGroup $sa.ResourceGroupName -ResourceName $sa.Name -ResourceType 'Microsoft.Storage/storageAccounts' `
                -ResourceId $sa.Id -Issue 'Uses Microsoft-managed encryption keys (not CMK)' `
                -Details ('KeySource: {0} | Infrastructure Encryption: {1}.' -f $keySource, $infraEnc) `
                -Recommendation 'For regulated workloads, configure Customer-Managed Keys (CMK) in Azure Key Vault.' -CisRef 'CIS 3.10'))
        }

        $worst = $saState.Worst
        $rows.Add([PSCustomObject]@{
            SubscriptionName     = $SubscriptionName
            SubscriptionId       = $SubscriptionId
            ResourceGroup        = [string]$sa.ResourceGroupName
            StorageAccountName   = [string]$sa.Name
            Location             = [string]$sa.Location
            Kind                 = [string]$sa.Kind
            Sku                  = [string]$sa.SkuName
            RiskLevel            = $worst
            HttpsOnly            = $httpsOnly
            MinTls               = $minTls
            BlobPublicAccess     = $blobPublic
            PublicContainers     = if ($pubContainers.Count -gt 0) { $pubContainers -join ', ' } else { $pubContStatus }
            PublicNetworkAccess  = $pubNetAccess
            NetworkDefaultAction = $netDefault
            PrivateEndpoints     = $peCount
            SharedKeyAllowed     = $sharedKey
            DefaultOAuth         = $defaultOAuth
            CrossTenantRep       = $xTenantRep
            KeySource            = $keySource
            InfraEncryption      = $infraEnc
            SoftDelete           = $softDelete
            Versioning           = $versioning
            FindingsSummary      = if ($issues.Count -gt 0) { $issues -join '; ' } else { 'No major issues' }
            ResourceId           = [string]$sa.Id
        })
    }

    return @{
        StorageAccounts = $rows.ToArray()
        Findings        = $findings.ToArray()
    }
}

# ===================================================================================================
# DEMO DATASET GENERATOR (Synthetic Multi-Subscription Azure Estate)
# ===================================================================================================
function New-AzureAuditDemoDataset {
    [CmdletBinding()]
    param(
        [int]$SnapshotAgeDays = 90,
        [AllowEmptyCollection()][object[]]$Exceptions = @()
    )

    $subProd = @{ Name = 'Contoso-Prod-Sub'; Id = '11111111-aaaa-4444-bbbb-000000000001' }
    $subDev  = @{ Name = 'Contoso-DevTest-Sub'; Id = '22222222-cccc-4444-dddd-000000000002' }
    $subShr  = @{ Name = 'Contoso-SharedServices-Sub'; Id = '33333333-eeee-4444-ffff-000000000003' }
    $subs = @($subProd, $subDev, $subShr)

    $now = [datetime]::UtcNow
    $allFindings = New-Object System.Collections.Generic.List[object]
    $allUnused   = New-Object System.Collections.Generic.List[object]
    $allVms      = New-Object System.Collections.Generic.List[object]
    $allRbac     = New-Object System.Collections.Generic.List[object]
    $allPips     = New-Object System.Collections.Generic.List[object]
    $allNsgRules = New-Object System.Collections.Generic.List[object]
    $allStorage  = New-Object System.Collections.Generic.List[object]

    # --- Synthetic VMs ---
    $demoVms = @(
        [PSCustomObject]@{
            SubscriptionName = $subProd.Name; SubscriptionId = $subProd.Id; ResourceGroup = 'rg-prod-web'
            VmName = 'vm-web-prod-01'; Location = 'eastus'; VmSize = 'Standard_D4s_v5'; vCpus = 4; MemoryGB = 16
            OsType = 'Windows'; OsOffer = 'WindowsServer 2022-datacenter'; PowerState = 'running'
            Zone = '1'; AvailabilitySet = 'None'; OsDiskName = 'osdisk-web-01'; OsDiskSizeGB = 128; OsDiskSku = 'Premium_LRS'
            DataDiskCount = 1; DataDiskTotalGB = 256; IsUnmanagedDisk = $false; DiskEncryptedHostOrAde = $true
            PrivateIps = '10.10.1.4'; PublicIps = '20.85.14.22 (pip-web-prod-01)'; VNet = 'vnet-prod-eastus'; Subnet = 'snet-web'
            NsgName = 'nsg-prod-web'; ManagedIdentity = 'SystemAssigned'; BootDiagnosticsEnabled = $true
            Tags = 'Env=Prod; Owner=WebPlatform'; ResourceId = "/subscriptions/$($subProd.Id)/resourceGroups/rg-prod-web/providers/Microsoft.Compute/virtualMachines/vm-web-prod-01"
        },
        [PSCustomObject]@{
            SubscriptionName = $subProd.Name; SubscriptionId = $subProd.Id; ResourceGroup = 'rg-prod-sql'
            VmName = 'vm-sql-prod-01'; Location = 'eastus'; VmSize = 'Standard_E8s_v5'; vCpus = 8; MemoryGB = 64
            OsType = 'Windows'; OsOffer = 'SQL2022-WS2022 Enterprise'; PowerState = 'running'
            Zone = '2'; AvailabilitySet = 'None'; OsDiskName = 'osdisk-sql-01'; OsDiskSizeGB = 128; OsDiskSku = 'Premium_LRS'
            DataDiskCount = 3; DataDiskTotalGB = 2048; IsUnmanagedDisk = $false; DiskEncryptedHostOrAde = $true
            PrivateIps = '10.10.2.10'; PublicIps = '20.85.14.99 (pip-sql-admin)'; VNet = 'vnet-prod-eastus'; Subnet = 'snet-data'
            NsgName = 'None'; ManagedIdentity = 'SystemAssigned'; BootDiagnosticsEnabled = $true
            Tags = 'Env=Prod; Owner=DataOps'; ResourceId = "/subscriptions/$($subProd.Id)/resourceGroups/rg-prod-sql/providers/Microsoft.Compute/virtualMachines/vm-sql-prod-01"
        },
        [PSCustomObject]@{
            SubscriptionName = $subProd.Name; SubscriptionId = $subProd.Id; ResourceGroup = 'rg-prod-app'
            VmName = 'vm-api-linux-01'; Location = 'eastus'; VmSize = 'Standard_D2s_v5'; vCpus = 2; MemoryGB = 8
            OsType = 'Linux'; OsOffer = 'Ubuntu 22.04-lts-gen2'; PowerState = 'running'
            Zone = '1'; AvailabilitySet = 'None'; OsDiskName = 'osdisk-api-01'; OsDiskSizeGB = 64; OsDiskSku = 'StandardSSD_LRS'
            DataDiskCount = 1; DataDiskTotalGB = 128; IsUnmanagedDisk = $false; DiskEncryptedHostOrAde = $false
            PrivateIps = '10.10.3.15'; PublicIps = 'None'; VNet = 'vnet-prod-eastus'; Subnet = 'snet-app'
            NsgName = 'nsg-prod-app'; ManagedIdentity = 'UserAssigned'; BootDiagnosticsEnabled = $true
            Tags = 'Env=Prod; Owner=AppTeam'; ResourceId = "/subscriptions/$($subProd.Id)/resourceGroups/rg-prod-app/providers/Microsoft.Compute/virtualMachines/vm-api-linux-01"
        },
        [PSCustomObject]@{
            SubscriptionName = $subDev.Name; SubscriptionId = $subDev.Id; ResourceGroup = 'rg-dev-sandbox'
            VmName = 'vm-dev-jump-01'; Location = 'eastus2'; VmSize = 'Standard_B2ms'; vCpus = 2; MemoryGB = 8
            OsType = 'Linux'; OsOffer = 'Ubuntu 20.04-lts'; PowerState = 'running'
            Zone = 'None'; AvailabilitySet = 'None'; OsDiskName = 'osdisk-jump-01'; OsDiskSizeGB = 64; OsDiskSku = 'Standard_LRS'
            DataDiskCount = 0; DataDiskTotalGB = 0; IsUnmanagedDisk = $false; DiskEncryptedHostOrAde = $false
            PrivateIps = '10.20.1.5'; PublicIps = '40.70.112.8 (pip-dev-jump)'; VNet = 'vnet-dev'; Subnet = 'snet-jump'
            NsgName = 'nsg-dev-jump'; ManagedIdentity = 'None'; BootDiagnosticsEnabled = $false
            Tags = 'Env=Dev'; ResourceId = "/subscriptions/$($subDev.Id)/resourceGroups/rg-dev-sandbox/providers/Microsoft.Compute/virtualMachines/vm-dev-jump-01"
        },
        [PSCustomObject]@{
            SubscriptionName = $subDev.Name; SubscriptionId = $subDev.Id; ResourceGroup = 'rg-dev-qa'
            VmName = 'vm-qa-legacy-01'; Location = 'eastus2'; VmSize = 'Standard_D4_v3'; vCpus = 4; MemoryGB = 16
            OsType = 'Windows'; OsOffer = 'WindowsServer 2016-datacenter'; PowerState = 'stopped'
            Zone = 'None'; AvailabilitySet = 'avset-legacy'; OsDiskName = 'osdisk-qa-legacy.vhd'; OsDiskSizeGB = 127; OsDiskSku = 'Standard_LRS'
            DataDiskCount = 1; DataDiskTotalGB = 512; IsUnmanagedDisk = $true; DiskEncryptedHostOrAde = $false
            PrivateIps = '10.20.2.12'; PublicIps = 'None'; VNet = 'vnet-dev'; Subnet = 'snet-qa'
            NsgName = 'nsg-dev-qa'; ManagedIdentity = 'None'; BootDiagnosticsEnabled = $false
            Tags = ''; ResourceId = "/subscriptions/$($subDev.Id)/resourceGroups/rg-dev-qa/providers/Microsoft.Compute/virtualMachines/vm-qa-legacy-01"
        },
        [PSCustomObject]@{
            SubscriptionName = $subDev.Name; SubscriptionId = $subDev.Id; ResourceGroup = 'rg-dev-perf'
            VmName = 'vm-loadgen-01'; Location = 'westus2'; VmSize = 'Standard_F8s_v2'; vCpus = 8; MemoryGB = 16
            OsType = 'Linux'; OsOffer = 'RedHat RHEL 9'; PowerState = 'deallocated'
            Zone = 'None'; AvailabilitySet = 'None'; OsDiskName = 'osdisk-loadgen-01'; OsDiskSizeGB = 128; OsDiskSku = 'Premium_LRS'
            DataDiskCount = 2; DataDiskTotalGB = 512; IsUnmanagedDisk = $false; DiskEncryptedHostOrAde = $false
            PrivateIps = '10.20.5.9'; PublicIps = 'None'; VNet = 'vnet-perf'; Subnet = 'snet-perf'
            NsgName = 'nsg-perf'; ManagedIdentity = 'None'; BootDiagnosticsEnabled = $true
            Tags = 'Env=Perf'; ResourceId = "/subscriptions/$($subDev.Id)/resourceGroups/rg-dev-perf/providers/Microsoft.Compute/virtualMachines/vm-loadgen-01"
        },
        [PSCustomObject]@{
            SubscriptionName = $subShr.Name; SubscriptionId = $subShr.Id; ResourceGroup = 'rg-shr-identity'
            VmName = 'vm-dc-01'; Location = 'eastus'; VmSize = 'Standard_D2s_v5'; vCpus = 2; MemoryGB = 8
            OsType = 'Windows'; OsOffer = 'WindowsServer 2022-datacenter-azure-edition'; PowerState = 'running'
            Zone = '1'; AvailabilitySet = 'None'; OsDiskName = 'osdisk-dc-01'; OsDiskSizeGB = 128; OsDiskSku = 'Premium_LRS'
            DataDiskCount = 1; DataDiskTotalGB = 64; IsUnmanagedDisk = $false; DiskEncryptedHostOrAde = $true
            PrivateIps = '10.0.1.4'; PublicIps = 'None'; VNet = 'vnet-hub'; Subnet = 'snet-identity'
            NsgName = 'nsg-identity'; ManagedIdentity = 'SystemAssigned'; BootDiagnosticsEnabled = $true
            Tags = 'Env=Prod; Tier=Tier0'; ResourceId = "/subscriptions/$($subShr.Id)/resourceGroups/rg-shr-identity/providers/Microsoft.Compute/virtualMachines/vm-dc-01"
        }
    )
    foreach ($v in $demoVms) { $allVms.Add($v) }
    foreach ($f in (Invoke-VmHygieneEvaluation -VmRecords $demoVms)) { $allFindings.Add($f) }

    # --- Synthetic Public IPs ---
    $demoPipsProd = @(
        [PSCustomObject]@{ Name = 'pip-web-prod-01'; ResourceGroupName = 'rg-prod-web'; Location = 'eastus'; SkuName = 'Standard'; AllocationMethod = 'Static'; IpAddress = '20.85.14.22'; IpVersion = 'IPv4'; Fqdn = 'web.contoso.cloudapp.azure.com'; AssociatedTo = 'NIC: nic-web-prod-01 (vm-web-prod-01)'; Id = "/subscriptions/$($subProd.Id)/resourceGroups/rg-prod-web/providers/Microsoft.Network/publicIPAddresses/pip-web-prod-01" },
        [PSCustomObject]@{ Name = 'pip-sql-admin'; ResourceGroupName = 'rg-prod-sql'; Location = 'eastus'; SkuName = 'Basic'; AllocationMethod = 'Static'; IpAddress = '20.85.14.99'; IpVersion = 'IPv4'; Fqdn = ''; AssociatedTo = 'NIC: nic-sql-prod-01 (vm-sql-prod-01)'; Id = "/subscriptions/$($subProd.Id)/resourceGroups/rg-prod-sql/providers/Microsoft.Network/publicIPAddresses/pip-sql-admin" },
        [PSCustomObject]@{ Name = 'pip-old-gateway'; ResourceGroupName = 'rg-prod-net'; Location = 'eastus'; SkuName = 'Standard'; AllocationMethod = 'Static'; IpAddress = '20.85.15.44'; IpVersion = 'IPv4'; Fqdn = ''; AssociatedTo = 'Unattached'; Id = "/subscriptions/$($subProd.Id)/resourceGroups/rg-prod-net/providers/Microsoft.Network/publicIPAddresses/pip-old-gateway" }
    )
    $demoPipsDev = @(
        [PSCustomObject]@{ Name = 'pip-dev-jump'; ResourceGroupName = 'rg-dev-sandbox'; Location = 'eastus2'; SkuName = 'Standard'; AllocationMethod = 'Static'; IpAddress = '40.70.112.8'; IpVersion = 'IPv4'; Fqdn = 'devjump.eastus2.cloudapp.azure.com'; AssociatedTo = 'NIC: nic-dev-jump (vm-dev-jump-01)'; Id = "/subscriptions/$($subDev.Id)/resourceGroups/rg-dev-sandbox/providers/Microsoft.Network/publicIPAddresses/pip-dev-jump" },
        [PSCustomObject]@{ Name = 'pip-dev-unused-02'; ResourceGroupName = 'rg-dev-sandbox'; Location = 'eastus2'; SkuName = 'Basic'; AllocationMethod = 'Dynamic'; IpAddress = ''; IpVersion = 'IPv4'; Fqdn = ''; AssociatedTo = 'Unattached'; Id = "/subscriptions/$($subDev.Id)/resourceGroups/rg-dev-sandbox/providers/Microsoft.Network/publicIPAddresses/pip-dev-unused-02" }
    )
    foreach ($p in ($demoPipsProd + $demoPipsDev)) {
        $subMatch = if ($p.Id -like "*$($subProd.Id)*") { $subProd } else { $subDev }
        $allPips.Add([PSCustomObject]@{
            SubscriptionName = $subMatch.Name; SubscriptionId = $subMatch.Id; ResourceGroup = $p.ResourceGroupName
            Name = $p.Name; Location = $p.Location; SkuName = $p.SkuName; AllocationMethod = $p.AllocationMethod
            IpAddress = $(if ($p.IpAddress) { $p.IpAddress } else { 'Dynamic/None' }); IpVersion = $p.IpVersion
            Fqdn = $p.Fqdn; AssociatedTo = $p.AssociatedTo
            Status = if ($p.AssociatedTo -eq 'Unattached') { 'Unattached' } else { 'Attached' }; ResourceId = $p.Id
        })
    }

    # --- Unused Resources Evaluation ---
    $uProd = Invoke-UnusedResourceEvaluation -SubscriptionName $subProd.Name -SubscriptionId $subProd.Id -SnapshotAgeDays $SnapshotAgeDays `
        -Disks @(
            @{ Name = 'disk-migrated-old-01'; ResourceGroupName = 'rg-prod-app'; Location = 'eastus'; DiskState = 'Unattached'; ManagedBy = ''; SkuName = 'Premium_LRS'; DiskSizeGB = 512; TimeCreated = $now.AddDays(-142); Id = "/subscriptions/$($subProd.Id)/resourceGroups/rg-prod-app/providers/Microsoft.Compute/disks/disk-migrated-old-01" },
            @{ Name = 'disk-temp-restore'; ResourceGroupName = 'rg-prod-sql'; Location = 'eastus'; DiskState = 'Unattached'; ManagedBy = ''; SkuName = 'StandardSSD_LRS'; DiskSizeGB = 1024; TimeCreated = $now.AddDays(-45); Id = "/subscriptions/$($subProd.Id)/resourceGroups/rg-prod-sql/providers/Microsoft.Compute/disks/disk-temp-restore" }
        ) `
        -PublicIps $demoPipsProd `
        -Snapshots @(
            @{ Name = 'snap-sql-prepatch-2025'; ResourceGroupName = 'rg-prod-sql'; Location = 'eastus'; SkuName = 'Standard_LRS'; DiskSizeGB = 1024; TimeCreated = $now.AddDays(-185); SourceResourceId = "/subscriptions/$($subProd.Id)/resourceGroups/rg-prod-sql/providers/Microsoft.Compute/disks/deleted-sql-disk"; Id = "/subscriptions/$($subProd.Id)/resourceGroups/rg-prod-sql/providers/Microsoft.Compute/snapshots/snap-sql-prepatch-2025" }
        ) `
        -ExistingDiskIds @{ "/subscriptions/$($subProd.Id)/resourcegroups/rg-prod-sql/providers/microsoft.compute/disks/osdisk-sql-01" = $true } `
        -LoadBalancers @(
            @{ Name = 'lb-retired-api'; ResourceGroupName = 'rg-prod-net'; Location = 'eastus'; SkuName = 'Standard'; FrontendCount = 1; BackendPoolCount = 1; BackendMemberCount = 0; Id = "/subscriptions/$($subProd.Id)/resourceGroups/rg-prod-net/providers/Microsoft.Network/loadBalancers/lb-retired-api" }
        ) `
        -RouteTables @(
            @{ Name = 'rt-legacy-dmz'; ResourceGroupName = 'rg-prod-net'; Location = 'eastus'; SubnetCount = 0; RouteCount = 3; Id = "/subscriptions/$($subProd.Id)/resourceGroups/rg-prod-net/providers/Microsoft.Network/routeTables/rt-legacy-dmz" }
        ) `
        -NatGateways @(
            @{ Name = 'natgw-idle-eastus'; ResourceGroupName = 'rg-prod-net'; Location = 'eastus'; SubnetCount = 0; Id = "/subscriptions/$($subProd.Id)/resourceGroups/rg-prod-net/providers/Microsoft.Network/natGateways/natgw-idle-eastus" }
        ) `
        -AppServicePlans @(
            @{ Name = 'asp-retired-portal'; ResourceGroupName = 'rg-prod-web'; Location = 'eastus'; Tier = 'Standard'; SkuName = 'S1'; NumberOfSites = 0; Id = "/subscriptions/$($subProd.Id)/resourceGroups/rg-prod-web/providers/Microsoft.Web/serverfarms/asp-retired-portal" }
        ) `
        -VmRecords @($demoVms | Where-Object { $_.SubscriptionId -eq $subProd.Id })
    foreach ($x in $uProd.UnusedResources) { $allUnused.Add($x) }
    foreach ($f in $uProd.Findings) { $allFindings.Add($f) }

    $uDev = Invoke-UnusedResourceEvaluation -SubscriptionName $subDev.Name -SubscriptionId $subDev.Id -SnapshotAgeDays $SnapshotAgeDays `
        -Disks @(
            @{ Name = 'disk-dev-scratch-09'; ResourceGroupName = 'rg-dev-sandbox'; Location = 'eastus2'; DiskState = 'Unattached'; ManagedBy = ''; SkuName = 'Standard_LRS'; DiskSizeGB = 256; TimeCreated = $now.AddDays(-110); Id = "/subscriptions/$($subDev.Id)/resourceGroups/rg-dev-sandbox/providers/Microsoft.Compute/disks/disk-dev-scratch-09" }
        ) `
        -PublicIps $demoPipsDev `
        -Nics @(
            @{ Name = 'nic-deleted-poc-01'; ResourceGroupName = 'rg-dev-sandbox'; Location = 'eastus2'; VirtualMachineId = ''; PrivateEndpointId = ''; PrivateIp = '10.20.1.99'; PublicIpId = ''; Id = "/subscriptions/$($subDev.Id)/resourceGroups/rg-dev-sandbox/providers/Microsoft.Network/networkInterfaces/nic-deleted-poc-01" }
        ) `
        -Nsgs @(
            @{ Name = 'nsg-orphan-poc'; ResourceGroupName = 'rg-dev-sandbox'; Location = 'eastus2'; AttachedSubnetCount = 0; AttachedNicCount = 0; CustomRuleCount = 4; Id = "/subscriptions/$($subDev.Id)/resourceGroups/rg-dev-sandbox/providers/Microsoft.Network/networkSecurityGroups/nsg-orphan-poc" }
        ) `
        -ResourceGroups @(
            @{ Name = 'rg-dev-empty-2025'; Location = 'eastus2'; ResourceCount = 0; Id = "/subscriptions/$($subDev.Id)/resourceGroups/rg-dev-empty-2025" }
        ) `
        -AvailabilitySets @(
            @{ Name = 'avset-decomm-01'; ResourceGroupName = 'rg-dev-qa'; Location = 'eastus2'; VmCount = 0; Id = "/subscriptions/$($subDev.Id)/resourceGroups/rg-dev-qa/providers/Microsoft.Compute/availabilitySets/avset-decomm-01" }
        ) `
        -VmRecords @($demoVms | Where-Object { $_.SubscriptionId -eq $subDev.Id })
    foreach ($x in $uDev.UnusedResources) { $allUnused.Add($x) }
    foreach ($f in $uDev.Findings) { $allFindings.Add($f) }

    # --- RBAC Auditor Evaluation ---
    $rProd = Invoke-RbacEvaluation -SubscriptionName $subProd.Name -SubscriptionId $subProd.Id `
        -CustomRoleRiskMap @{ 'Contoso Deployer Custom' = @{ Level = 'High'; Reason = 'Custom role grants wildcard Microsoft.Authorization/*/Write' } } `
        -ResourceLocks @(
            @{ Name = 'lock-rg-prod-sql'; ResourceGroupName = 'rg-prod-sql'; Level = 'CanNotDelete'; Scope = "/subscriptions/$($subProd.Id)/resourceGroups/rg-prod-sql" }
        ) `
        -ResourceGroupsForGov @(
            @{ Name = 'rg-prod-web'; Tags = @{ Environment = 'Prod'; Owner = 'WebPlatform' }; Id = "/subscriptions/$($subProd.Id)/resourceGroups/rg-prod-web" },
            @{ Name = 'rg-prod-sql'; Tags = @{ Environment = 'Prod'; Owner = 'DataOps'; CostCenter = 'CC-401' }; Id = "/subscriptions/$($subProd.Id)/resourceGroups/rg-prod-sql" }
        ) `
        -Assignments @(
            @{ DisplayName = 'Jordan Alvarez'; SignInName = 'jalvarez@contoso.com'; ObjectType = 'User'; ObjectId = 'u-01'; RoleDefinitionName = 'Owner'; Scope = "/subscriptions/$($subProd.Id)"; RoleAssignmentId = "/subscriptions/$($subProd.Id)/providers/Microsoft.Authorization/roleAssignments/ra-01" },
            @{ DisplayName = 'Morgan Lee'; SignInName = 'mlee@contoso.com'; ObjectType = 'User'; ObjectId = 'u-02'; RoleDefinitionName = 'Owner'; Scope = "/subscriptions/$($subProd.Id)"; RoleAssignmentId = "/subscriptions/$($subProd.Id)/providers/Microsoft.Authorization/roleAssignments/ra-02" },
            @{ DisplayName = 'Samira Patel'; SignInName = 'spatel@contoso.com'; ObjectType = 'User'; ObjectId = 'u-03'; RoleDefinitionName = 'Owner'; Scope = "/subscriptions/$($subProd.Id)"; RoleAssignmentId = "/subscriptions/$($subProd.Id)/providers/Microsoft.Authorization/roleAssignments/ra-03" },
            @{ DisplayName = 'ext-vendor@partner.io'; SignInName = 'ext-vendor_partner.io#EXT#@contoso.onmicrosoft.com'; ObjectType = 'User'; ObjectId = 'u-04'; RoleDefinitionName = 'Owner'; Scope = "/subscriptions/$($subProd.Id)"; RoleAssignmentId = "/subscriptions/$($subProd.Id)/providers/Microsoft.Authorization/roleAssignments/ra-04" },
            @{ DisplayName = 'sp-terraform-cicd'; SignInName = ''; ObjectType = 'ServicePrincipal'; ObjectId = 'sp-01'; RoleDefinitionName = 'Contoso Deployer Custom'; Scope = "/subscriptions/$($subProd.Id)"; RoleAssignmentId = "/subscriptions/$($subProd.Id)/providers/Microsoft.Authorization/roleAssignments/ra-05" },
            @{ DisplayName = 'AZ-Ops-Readers'; SignInName = ''; ObjectType = 'Group'; ObjectId = 'grp-01'; RoleDefinitionName = 'Reader'; Scope = "/subscriptions/$($subProd.Id)"; RoleAssignmentId = "/subscriptions/$($subProd.Id)/providers/Microsoft.Authorization/roleAssignments/ra-06" },
            @{ DisplayName = '00000000-dead-beef-0000-111111111111'; SignInName = ''; ObjectType = 'Unknown'; ObjectId = '00000000-dead-beef-0000-111111111111'; RoleDefinitionName = 'Contributor'; Scope = "/subscriptions/$($subProd.Id)/resourceGroups/rg-prod-app"; RoleAssignmentId = "/subscriptions/$($subProd.Id)/providers/Microsoft.Authorization/roleAssignments/ra-07" },
            @{ DisplayName = 'legacy-coadmin@contoso.com'; SignInName = 'legacy-coadmin@contoso.com'; ObjectType = 'User'; ObjectId = 'u-99'; RoleDefinitionName = 'CoAdministrator'; Scope = "/subscriptions/$($subProd.Id)"; IsClassicAdmin = $true; RoleAssignmentId = "/subscriptions/$($subProd.Id)/providers/Microsoft.Authorization/classicAdministrators/ca-01" }
        )
    foreach ($x in $rProd.Assignments) { $allRbac.Add($x) }
    foreach ($f in $rProd.Findings) { $allFindings.Add($f) }

    $rDev = Invoke-RbacEvaluation -SubscriptionName $subDev.Name -SubscriptionId $subDev.Id -Assignments @(
        @{ DisplayName = 'AZ-Dev-Engineers'; SignInName = ''; ObjectType = 'Group'; ObjectId = 'grp-02'; RoleDefinitionName = 'Contributor'; Scope = "/subscriptions/$($subDev.Id)"; RoleAssignmentId = "/subscriptions/$($subDev.Id)/providers/Microsoft.Authorization/roleAssignments/ra-11" },
        @{ DisplayName = 'Taylor Brooks'; SignInName = 'tbrooks@contoso.com'; ObjectType = 'User'; ObjectId = 'u-08'; RoleDefinitionName = 'User Access Administrator'; Scope = "/subscriptions/$($subDev.Id)"; RoleAssignmentId = "/subscriptions/$($subDev.Id)/providers/Microsoft.Authorization/roleAssignments/ra-12" }
    )
    foreach ($x in $rDev.Assignments) { $allRbac.Add($x) }
    foreach ($f in $rDev.Findings) { $allFindings.Add($f) }

    # --- Public Exposure Evaluation ---
    $peProd = Invoke-PublicExposureEvaluation -SubscriptionName $subProd.Name -SubscriptionId $subProd.Id `
        -PublicIps $demoPipsProd `
        -ExposedNicsWithoutNsg @(
            @{ Name = 'nic-sql-prod-01'; ResourceGroupName = 'rg-prod-sql'; PrivateIp = '10.10.2.10'; PublicIpAddress = '20.85.14.99'; VmName = 'vm-sql-prod-01'; Id = "/subscriptions/$($subProd.Id)/resourceGroups/rg-prod-sql/providers/Microsoft.Network/networkInterfaces/nic-sql-prod-01" }
        ) `
        -Nsgs @(
            @{ Id = "/subscriptions/$($subProd.Id)/resourceGroups/rg-prod-web/providers/Microsoft.Network/networkSecurityGroups/nsg-prod-web"; AttachedSubnetCount = 1; AttachedNicCount = 1; HasPublicIp = $true; AttachedToSummary = 'Subnet: snet-web (pip-web-prod-01)' }
        ) `
        -NsgRules @(
            @{ NsgName = 'nsg-prod-web'; NsgId = "/subscriptions/$($subProd.Id)/resourceGroups/rg-prod-web/providers/Microsoft.Network/networkSecurityGroups/nsg-prod-web"; ResourceGroupName = 'rg-prod-web'; RuleName = 'Allow-RDP-Range-Temp'; Priority = 110; Direction = 'Inbound'; Access = 'Allow'; Protocol = 'Tcp'; SourceAddressPrefix = '0.0.0.0/0'; DestinationPortRange = '3380-3395' },
            @{ NsgName = 'nsg-prod-web'; NsgId = "/subscriptions/$($subProd.Id)/resourceGroups/rg-prod-web/providers/Microsoft.Network/networkSecurityGroups/nsg-prod-web"; ResourceGroupName = 'rg-prod-web'; RuleName = 'Deny-Telnet-Edge'; Priority = 100; Direction = 'Inbound'; Access = 'Deny'; Protocol = 'Tcp'; SourceAddressPrefix = '*'; DestinationPortRange = '23' },
            @{ NsgName = 'nsg-prod-web'; NsgId = "/subscriptions/$($subProd.Id)/resourceGroups/rg-prod-web/providers/Microsoft.Network/networkSecurityGroups/nsg-prod-web"; ResourceGroupName = 'rg-prod-web'; RuleName = 'Allow-Telnet-Legacy'; Priority = 200; Direction = 'Inbound'; Access = 'Allow'; Protocol = 'Tcp'; SourceAddressPrefix = 'Internet'; DestinationPortRange = '23' },
            @{ NsgName = 'nsg-prod-web'; NsgId = "/subscriptions/$($subProd.Id)/resourceGroups/rg-prod-web/providers/Microsoft.Network/networkSecurityGroups/nsg-prod-web"; ResourceGroupName = 'rg-prod-web'; RuleName = 'Allow-HTTP-Any'; Priority = 130; Direction = 'Inbound'; Access = 'Allow'; Protocol = 'Tcp'; SourceAddressPrefix = 'Internet'; DestinationPortRange = '80' }
        ) `
        -PaasExposures @(
            [PSCustomObject]@{ Name = 'sql-contoso-prod'; ResourceGroupName = 'rg-prod-sql'; ResourceType = 'Microsoft.Sql/servers'; Category = 'PaaS Public Access'; Severity = 'High'; Issue = 'Azure SQL Server has public network access enabled with wide firewall rule'; Details = 'PublicNetworkAccess=Enabled; firewall rule AllowAllAzureIPs (0.0.0.0-0.0.0.0) detected.'; Recommendation = 'Disable public network access and use Private Endpoint.'; CisRef = 'CIS 4.x'; Id = "/subscriptions/$($subProd.Id)/resourceGroups/rg-prod-sql/providers/Microsoft.Sql/servers/sql-contoso-prod" },
            [PSCustomObject]@{ Name = 'app-contoso-portal'; ResourceGroupName = 'rg-prod-web'; ResourceType = 'Microsoft.Web/sites'; Category = 'App Service Security'; Severity = 'High'; Issue = 'App Service allows FTP/FTPS or legacy TLS with public access enabled'; Details = 'HttpsOnly=False, FtpsState=AllAllowed, MinTlsVersion=1.1, PublicNetworkAccess=Enabled.'; Recommendation = 'Enable HTTPS-only, set MinTlsVersion=1.2, set FtpsState=Disabled or FtpsOnly.'; CisRef = 'CIS 9.x'; Id = "/subscriptions/$($subProd.Id)/resourceGroups/rg-prod-web/providers/Microsoft.Web/sites/app-contoso-portal" },
            [PSCustomObject]@{ Name = 'acrcontosoprod'; ResourceGroupName = 'rg-prod-app'; ResourceType = 'Microsoft.ContainerRegistry/registries'; Category = 'ACR Exposure'; Severity = 'High'; Issue = 'Container Registry has Admin User and public network access enabled'; Details = 'AdminUserEnabled=True, PublicNetworkAccess=Enabled.'; Recommendation = 'Disable Admin User, use Managed Identity/RBAC, and restrict with Private Endpoint.'; CisRef = 'CIS 7.x'; Id = "/subscriptions/$($subProd.Id)/resourceGroups/rg-prod-app/providers/Microsoft.ContainerRegistry/registries/acrcontosoprod" },
            [PSCustomObject]@{ Name = 'cosmos-contoso-orders'; ResourceGroupName = 'rg-prod-sql'; ResourceType = 'Microsoft.DocumentDB/databaseAccounts'; Category = 'Cosmos DB Exposure'; Severity = 'High'; Issue = 'Cosmos DB allows public network access with local key auth enabled'; Details = 'PublicNetworkAccess=Enabled, DisableLocalAuth=False.'; Recommendation = 'Disable local auth (use Entra ID RBAC) and restrict public network access.'; CisRef = 'CIS 4.x'; Id = "/subscriptions/$($subProd.Id)/resourceGroups/rg-prod-sql/providers/Microsoft.DocumentDB/databaseAccounts/cosmos-contoso-orders" },
            [PSCustomObject]@{ Name = 'aks-contoso-prod'; ResourceGroupName = 'rg-prod-app'; ResourceType = 'Microsoft.ContainerService/managedClusters'; Category = 'AKS Exposure'; Severity = 'High'; Issue = 'AKS API server is publicly reachable without authorized IP ranges'; Details = 'EnablePrivateCluster=False, AuthorizedIpRanges=None.'; Recommendation = 'Enable private cluster or configure ApiServerAccessProfile authorized IP ranges.'; CisRef = 'CIS 7.x'; Id = "/subscriptions/$($subProd.Id)/resourceGroups/rg-prod-app/providers/Microsoft.ContainerService/managedClusters/aks-contoso-prod" }
        )
    foreach ($x in $peProd.RiskyNsgRules) { $allNsgRules.Add($x) }
    foreach ($f in $peProd.Findings) { $allFindings.Add($f) }

    $peDev = Invoke-PublicExposureEvaluation -SubscriptionName $subDev.Name -SubscriptionId $subDev.Id `
        -PublicIps $demoPipsDev `
        -Nsgs @(
            @{ Id = "/subscriptions/$($subDev.Id)/resourceGroups/rg-dev-sandbox/providers/Microsoft.Network/networkSecurityGroups/nsg-dev-jump"; AttachedSubnetCount = 0; AttachedNicCount = 1; HasPublicIp = $true; AttachedToSummary = 'NIC: nic-dev-jump (pip-dev-jump)' },
            @{ Id = "/subscriptions/$($subDev.Id)/resourceGroups/rg-dev-sandbox/providers/Microsoft.Network/networkSecurityGroups/nsg-orphan-poc"; AttachedSubnetCount = 0; AttachedNicCount = 0; HasPublicIp = $false; AttachedToSummary = 'None' }
        ) `
        -NsgRules @(
            @{ NsgName = 'nsg-dev-jump'; NsgId = "/subscriptions/$($subDev.Id)/resourceGroups/rg-dev-sandbox/providers/Microsoft.Network/networkSecurityGroups/nsg-dev-jump"; ResourceGroupName = 'rg-dev-sandbox'; RuleName = 'Allow-SSH-And-SQL'; Priority = 100; Direction = 'Inbound'; Access = 'Allow'; Protocol = 'Tcp'; SourceAddressPrefix = '*'; DestinationPortRanges = @('22', '1433') },
            @{ NsgName = 'nsg-orphan-poc'; NsgId = "/subscriptions/$($subDev.Id)/resourceGroups/rg-dev-sandbox/providers/Microsoft.Network/networkSecurityGroups/nsg-orphan-poc"; ResourceGroupName = 'rg-dev-sandbox'; RuleName = 'Allow-All-Any'; Priority = 105; Direction = 'Inbound'; Access = 'Allow'; Protocol = '*'; SourceAddressPrefix = '*'; DestinationPortRange = '*' }
        )
    foreach ($x in $peDev.RiskyNsgRules) { $allNsgRules.Add($x) }
    foreach ($f in $peDev.Findings) { $allFindings.Add($f) }

    # --- Storage Security Evaluation ---
    $stProd = Invoke-StorageSecurityEvaluation -SubscriptionName $subProd.Name -SubscriptionId $subProd.Id -StorageAccounts @(
        @{
            Name = 'stcontosopublic01'; ResourceGroupName = 'rg-prod-web'; Location = 'eastus'; Kind = 'StorageV2'; SkuName = 'Standard_GRS'
            EnableHttpsTrafficOnly = $false; MinimumTlsVersion = 'TLS1_0'; AllowBlobPublicAccess = $true
            PublicContainerNames = @('marketing-assets', 'exports-2026'); ContainerCheckStatus = 'Checked'
            AllowSharedKeyAccess = $true; DefaultToOAuthAuthentication = $false; PublicNetworkAccess = 'Enabled'
            NetworkDefaultAction = 'Allow'; PrivateEndpointCount = 0; AllowCrossTenantReplication = $true
            KeySource = 'Microsoft.Storage'; RequireInfrastructureEncryption = $false; BlobSoftDeleteEnabled = $false; BlobVersioningEnabled = $false
            IsSftpEnabled = $false; IsNfsV3Enabled = $false; HasWildcardIpRule = $false
            HasWildcardCors = $true; HasSasExpirationPolicy = $false
            Id = "/subscriptions/$($subProd.Id)/resourceGroups/rg-prod-web/providers/Microsoft.Storage/storageAccounts/stcontosopublic01"
        },
        @{
            Name = 'stcontososecure01'; ResourceGroupName = 'rg-prod-app'; Location = 'eastus'; Kind = 'StorageV2'; SkuName = 'Standard_ZRS'
            EnableHttpsTrafficOnly = $true; MinimumTlsVersion = 'TLS1_2'; AllowBlobPublicAccess = $false
            PublicContainerNames = @(); ContainerCheckStatus = 'Disabled at account'
            AllowSharedKeyAccess = $false; DefaultToOAuthAuthentication = $true; PublicNetworkAccess = 'Disabled'
            NetworkDefaultAction = 'Deny'; PrivateEndpointCount = 2; AllowCrossTenantReplication = $false
            KeySource = 'Microsoft.Keyvault'; RequireInfrastructureEncryption = $true; BlobSoftDeleteEnabled = $true; BlobVersioningEnabled = $true
            IsSftpEnabled = $false; IsNfsV3Enabled = $false; HasWildcardIpRule = $false
            Id = "/subscriptions/$($subProd.Id)/resourceGroups/rg-prod-app/providers/Microsoft.Storage/storageAccounts/stcontososecure01"
        }
    )
    foreach ($x in $stProd.StorageAccounts) { $allStorage.Add($x) }
    foreach ($f in $stProd.Findings) { $allFindings.Add($f) }

    $stDev = Invoke-StorageSecurityEvaluation -SubscriptionName $subDev.Name -SubscriptionId $subDev.Id -StorageAccounts @(
        @{
            Name = 'stcontosodevlogs01'; ResourceGroupName = 'rg-dev-sandbox'; Location = 'eastus2'; Kind = 'Storage'; SkuName = 'Standard_LRS'
            EnableHttpsTrafficOnly = $true; MinimumTlsVersion = 'TLS1_1'; AllowBlobPublicAccess = $true
            PublicContainerNames = @(); ContainerCheckStatus = 'Checked (0 public)'
            AllowSharedKeyAccess = $true; DefaultToOAuthAuthentication = $false; PublicNetworkAccess = 'Enabled'
            NetworkDefaultAction = 'Allow'; PrivateEndpointCount = 0; AllowCrossTenantReplication = $false
            KeySource = 'Microsoft.Storage'; RequireInfrastructureEncryption = $false; BlobSoftDeleteEnabled = $false; BlobVersioningEnabled = $false
            IsSftpEnabled = $true; IsNfsV3Enabled = $false; HasWildcardIpRule = $false
            Id = "/subscriptions/$($subDev.Id)/resourceGroups/rg-dev-sandbox/providers/Microsoft.Storage/storageAccounts/stcontosodevlogs01"
        }
    )
    foreach ($x in $stDev.StorageAccounts) { $allStorage.Add($x) }
    foreach ($f in $stDev.Findings) { $allFindings.Add($f) }

    $sortedFindings = @($allFindings.ToArray() | Sort-Object @{ Expression = { $_.SeverityRank }; Descending = $true }, Auditor, SubscriptionName, ResourceName)
    $exRes = Apply-AuditExceptions -Findings $sortedFindings -Exceptions $Exceptions
    $sortedFindings = @($exRes.Findings)
    $score = Get-AuditPostureScore -Findings $sortedFindings
    $estMonthlyWaste = [Math]::Round((($allUnused | Measure-Object -Property EstMonthlyCost -Sum).Sum), 2)
    $demoNotes = New-Object System.Collections.Generic.List[string]
    $demoNotes.Add('DEMO MODE active — synthetic multi-subscription Azure estate loaded offline.')
    foreach ($en in @($exRes.ExpiredNotes)) { $demoNotes.Add($en) }

    return [PSCustomObject]@{
        IsDemo              = $true
        GeneratedLocal      = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        TenantId            = '00000000-0000-0000-0000-00000000DEMO'
        Operator            = 'demo-auditor@contoso.com (DEMO DATA)'
        ToolVersion         = $script:ToolVersion
        SnapshotAgeDays     = $SnapshotAgeDays
        SuppressedCount     = [int]$exRes.SuppressedCount
        PricingSource       = 'Heuristic USD (Demo)'
        Subscriptions       = @($subs | ForEach-Object { [PSCustomObject]@{ Name = $_.Name; Id = $_.Id; Status = 'Completed (Demo)' } })
        Posture             = $score
        TotalMonthlyWaste   = $estMonthlyWaste
        Findings            = $sortedFindings
        UnusedResources     = @($allUnused.ToArray() | Sort-Object @{ Expression = { $_.EstMonthlyCost }; Descending = $true }, ResourceType)
        VmInventory         = @($allVms.ToArray() | Sort-Object SubscriptionName, VmName)
        RbacAssignments     = @($allRbac.ToArray() | Sort-Object @{ Expression = { Get-AuditSeverityRank $_.RiskLevel }; Descending = $true }, SubscriptionName, PrincipalName)
        PublicIps           = @($allPips.ToArray() | Sort-Object SubscriptionName, Name)
        RiskyNsgRules       = @($allNsgRules.ToArray() | Sort-Object @{ Expression = { Get-AuditSeverityRank $_.Severity }; Descending = $true }, NsgName, Priority)
        StorageAccounts     = @($allStorage.ToArray() | Sort-Object @{ Expression = { Get-AuditSeverityRank $_.RiskLevel }; Descending = $true }, StorageAccountName)
        ModuleNotes         = $demoNotes.ToArray()
    }
}

# ===================================================================================================
# LIVE AZURE AUDIT ORCHESTRATOR (Strictly Read-Only)
# ===================================================================================================
function Invoke-AzureLiveAudit {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object[]]$Subscriptions,
        [Parameter(Mandatory)][hashtable]$Options,
        [string]$Operator = 'Unknown'
    )
    $allFindings = New-Object System.Collections.Generic.List[object]
    $allUnused   = New-Object System.Collections.Generic.List[object]
    $allVms      = New-Object System.Collections.Generic.List[object]
    $allRbac     = New-Object System.Collections.Generic.List[object]
    $allPips     = New-Object System.Collections.Generic.List[object]
    $allNsgRules = New-Object System.Collections.Generic.List[object]
    $allStorage  = New-Object System.Collections.Generic.List[object]
    $subSummary  = New-Object System.Collections.Generic.List[object]
    $modNotes    = New-Object System.Collections.Generic.List[string]

    $hasResources = [bool](Get-Module -ListAvailable -Name 'Az.Resources')
    $hasCompute   = [bool](Get-Module -ListAvailable -Name 'Az.Compute')
    $hasNetwork   = [bool](Get-Module -ListAvailable -Name 'Az.Network')
    $hasStorage   = [bool](Get-Module -ListAvailable -Name 'Az.Storage')
    $hasSql       = [bool](Get-Module -ListAvailable -Name 'Az.Sql')
    $hasKv        = [bool](Get-Module -ListAvailable -Name 'Az.KeyVault')
    $hasWeb       = [bool](Get-Module -ListAvailable -Name 'Az.Websites')
    $hasAcr       = [bool](Get-Module -ListAvailable -Name 'Az.ContainerRegistry')
    $hasCosmos    = [bool](Get-Module -ListAvailable -Name 'Az.CosmosDB')
    $hasAks       = [bool](Get-Module -ListAvailable -Name 'Az.Aks')

    if ($hasResources) { Import-Module Az.Resources -ErrorAction SilentlyContinue }
    if ($hasCompute)   { Import-Module Az.Compute   -ErrorAction SilentlyContinue }
    if ($hasNetwork)   { Import-Module Az.Network   -ErrorAction SilentlyContinue }
    if ($hasStorage)   { Import-Module Az.Storage   -ErrorAction SilentlyContinue }
    if ($hasSql)       { Import-Module Az.Sql       -ErrorAction SilentlyContinue }
    if ($hasKv)        { Import-Module Az.KeyVault  -ErrorAction SilentlyContinue }
    if ($hasWeb)       { Import-Module Az.Websites  -ErrorAction SilentlyContinue }
    if ($hasAcr)       { Import-Module Az.ContainerRegistry -ErrorAction SilentlyContinue }
    if ($hasCosmos)    { Import-Module Az.CosmosDB  -ErrorAction SilentlyContinue }
    if ($hasAks)       { Import-Module Az.Aks       -ErrorAction SilentlyContinue }

    $diskCostTable = $script:DiskCostPerGbMonth
    $pricingSource = 'Heuristic USD'
    if ($Options.ContainsKey('UseLivePricing') -and [bool]$Options.UseLivePricing) {
        Set-AuditProgress -Percent 3 -Status 'Fetching live Managed Disk rates from Azure Retail Prices API...'
        $livePrices = Get-AzureRetailDiskRates -Region 'eastus' -BaseCostTable $script:DiskCostPerGbMonth
        $diskCostTable = $livePrices.Rates
        $pricingSource = $livePrices.Source
        Write-AuditLog -Level 'INFO' -Category 'Pricing' -Message ('Pricing source: {0}' -f $pricingSource)
    }

    $tenantId = ''
    try {
        $ctxInit = Get-AzContext -ErrorAction SilentlyContinue
        if ($ctxInit -and $ctxInit.Tenant -and $ctxInit.Tenant.Id) { $tenantId = [string]$ctxInit.Tenant.Id }
    } catch { }

    $totalSubs = [Math]::Max(1, $Subscriptions.Count)
    $subIndex = 0

    foreach ($sub in $Subscriptions) {
        Test-AuditCancelled
        $subIndex++
        $subId   = [string]$sub.Id
        $subName = [string]$sub.Name
        $basePct = [int]((($subIndex - 1) / $totalSubs) * 90) + 5
        Set-AuditProgress -Percent $basePct -Status ('Auditing subscription {0}/{1}: {2}' -f $subIndex, $totalSubs, $subName)
        Write-AuditLog -Level 'INFO' -Category 'Scope' -Message ('Switching context to subscription: {0} ({1})' -f $subName, $subId)

        $subStatus = 'Completed'
        $subProfile = $null
        try {
            $subProfile = Set-AzContext -SubscriptionId $subId -Scope Process -ErrorAction Stop
        } catch {
            $err = Get-AuditErrorText $_
            Write-AuditLog -Level 'ERROR' -Category 'Scope' -Message ('Failed to select subscription {0}: {1}' -f $subName, $err)
            $subSummary.Add([PSCustomObject]@{ Name = $subName; Id = $subId; Status = ('Error: {0}' -f $err) })
            continue
        }

        # Cache shared network & compute lookups once per subscription to minimize API calls
        $rawNics = @()
        $rawPips = @()
        $rawNsgs = @()
        $rawLbs  = @()
        $rawDisks = @()
        $rawSnaps = @()
        $rawVms   = @()
        $rawRgs   = @()
        $rawAvs   = @()

        $needNetwork = ($Options.RunUnused -or $Options.RunVmInventory -or $Options.RunPublicExposure)
        $needCompute = ($Options.RunUnused -or $Options.RunVmInventory)

        if ($needNetwork -and $hasNetwork) {
            try {
                Write-AuditLog -Level 'INFO' -Category 'Network' -Message ('[{0}] Collecting NICs, Public IPs, NSGs, Load Balancers...' -f $subName)
                $rawPips = @(Get-AzPublicIpAddress -DefaultProfile $subProfile -ErrorAction Stop)
                $rawNics = @(Get-AzNetworkInterface -DefaultProfile $subProfile -ErrorAction Stop)
                $rawNsgs = @(Get-AzNetworkSecurityGroup -DefaultProfile $subProfile -ErrorAction Stop)
                $rawLbs  = @(Get-AzLoadBalancer -DefaultProfile $subProfile -ErrorAction Stop)
            } catch {
                Write-AuditLog -Level 'WARN' -Category 'Network' -Message ('[{0}] Partial/failed network inventory: {1}' -f $subName, (Get-AuditErrorText $_))
                $subStatus = 'Partial'
            }
        } elseif ($needNetwork -and -not $hasNetwork) {
            $note = 'Az.Network not installed; NIC/PIP/NSG/LB checks skipped.'
            if (-not $modNotes.Contains($note)) { $modNotes.Add($note) }
        }

        # Build quick lookup maps for NICs, PIPs, and NSG exposure
        $pipById = @{}
        $pipObjects = New-Object System.Collections.Generic.List[object]
        $nicToVmName = @{}
        $nicById = @{}
        $subnetHasPip = @{}
        $nsgHasPip = @{}
        $nsgAttachSummary = @{}

        foreach ($nic in $rawNics) {
            $nicKey = ([string]$nic.Id).ToLowerInvariant()
            $nicById[$nicKey] = $nic
            if ($nic.VirtualMachine -and $nic.VirtualMachine.Id) {
                $nicToVmName[$nicKey] = Get-ResourceNameFromId -ResourceId $nic.VirtualMachine.Id
            }
        }

        foreach ($p in $rawPips) {
            $pipKey = ([string]$p.Id).ToLowerInvariant()
            $assoc = 'Unattached'
            if ($p.IpConfiguration -and $p.IpConfiguration.Id) {
                $icId = [string]$p.IpConfiguration.Id
                if ($icId -match '/networkInterfaces/([^/]+)') {
                    $nicN = $Matches[1]
                    $vmIdMatch = ($rawNics | Where-Object { $_.Name -eq $nicN -and $_.ResourceGroupName -eq $p.ResourceGroupName } | Select-Object -First 1)
                    if ($vmIdMatch -and $vmIdMatch.VirtualMachine -and $vmIdMatch.VirtualMachine.Id) {
                        $assoc = ('VM NIC: {0} ({1})' -f $nicN, (Get-ResourceNameFromId $vmIdMatch.VirtualMachine.Id))
                    } else {
                        $assoc = ('NIC: {0}' -f $nicN)
                    }
                    if ($vmIdMatch) {
                        if ($vmIdMatch.NetworkSecurityGroup -and $vmIdMatch.NetworkSecurityGroup.Id) {
                            $nsgHasPip[([string]$vmIdMatch.NetworkSecurityGroup.Id).ToLowerInvariant()] = $true
                        }
                        if ($vmIdMatch.IpConfigurations -and $vmIdMatch.IpConfigurations.Count -gt 0 -and $vmIdMatch.IpConfigurations[0].Subnet) {
                            $subnetHasPip[([string]$vmIdMatch.IpConfigurations[0].Subnet.Id).ToLowerInvariant()] = $true
                        }
                    }
                } elseif ($icId -match '/loadBalancers/([^/]+)') { $assoc = ('Load Balancer: {0}' -f $Matches[1]) }
                elseif ($icId -match '/applicationGateways/([^/]+)') { $assoc = ('App Gateway: {0}' -f $Matches[1]) }
                elseif ($icId -match '/azureFirewalls/([^/]+)') { $assoc = ('Azure Firewall: {0}' -f $Matches[1]) }
                elseif ($icId -match '/bastionHosts/([^/]+)') { $assoc = ('Bastion: {0}' -f $Matches[1]) }
                elseif ($icId -match '/virtualNetworkGateways/([^/]+)') { $assoc = ('VPN/ER Gateway: {0}' -f $Matches[1]) }
                else { $assoc = Get-ResourceNameFromId -ResourceId $icId }
            } elseif ($p.NatGateway -and $p.NatGateway.Id) {
                $assoc = ('NAT Gateway: {0}' -f (Get-ResourceNameFromId $p.NatGateway.Id))
            }

            $ipAddr = if ($p.IpAddress -and $p.IpAddress -ne 'Not Assigned') { [string]$p.IpAddress } else { '' }
            $skuStr = if ($p.Sku -and $p.Sku.Name) { [string]$p.Sku.Name } else { 'Basic' }
            $fqdnStr = if ($p.DnsSettings -and $p.DnsSettings.Fqdn) { [string]$p.DnsSettings.Fqdn } else { '' }
            $pipObj = [PSCustomObject]@{
                SubscriptionName  = $subName
                SubscriptionId    = $subId
                ResourceGroup     = [string]$p.ResourceGroupName
                ResourceGroupName = [string]$p.ResourceGroupName
                Name              = [string]$p.Name
                Location          = [string]$p.Location
                SkuName           = $skuStr
                AllocationMethod  = [string]$p.PublicIpAllocationMethod
                IpAddress         = $ipAddr
                IpVersion         = [string]$p.PublicIpAddressVersion
                Fqdn              = $fqdnStr
                AssociatedTo      = $assoc
                Status            = if ($assoc -eq 'Unattached') { 'Unattached' } else { 'Attached' }
                Id                = [string]$p.Id
                ResourceId        = [string]$p.Id
            }
            $pipById[$pipKey] = $pipObj
            $pipObjects.Add($pipObj)
            if ($Options.RunPublicExposure) {
                $allPips.Add([PSCustomObject]@{
                    SubscriptionName = $subName; SubscriptionId = $subId; ResourceGroup = $p.ResourceGroupName
                    Name = $p.Name; Location = $p.Location; SkuName = $skuStr; AllocationMethod = [string]$p.PublicIpAllocationMethod
                    IpAddress = $(if ($ipAddr) { $ipAddr } else { 'Dynamic/None' }); IpVersion = [string]$p.PublicIpAddressVersion
                    Fqdn = $fqdnStr; AssociatedTo = $assoc; Status = $pipObj.Status; ResourceId = [string]$p.Id
                })
            }
        }

        # Map subnet -> NSG (for VM inventory + Public exposure)
        $subnetToNsg = @{}
        $nsgSummaries = New-Object System.Collections.Generic.List[object]
        $nsgRuleInputs = New-Object System.Collections.Generic.List[object]
        foreach ($g in $rawNsgs) {
            $gKey = ([string]$g.Id).ToLowerInvariant()
            $snList = @($g.Subnets | Where-Object { $_ -and $_.Id })
            $ncList = @($g.NetworkInterfaces | Where-Object { $_ -and $_.Id })
            $hasPip = $nsgHasPip.ContainsKey($gKey)
            $targets = New-Object System.Collections.Generic.List[string]
            foreach ($sn in $snList) {
                $snKey = ([string]$sn.Id).ToLowerInvariant()
                $subnetToNsg[$snKey] = [string]$g.Name
                $targets.Add('Subnet: ' + (Get-ResourceNameFromId $sn.Id))
                if ($subnetHasPip.ContainsKey($snKey)) { $hasPip = $true }
            }
            foreach ($nc in $ncList) {
                $targets.Add('NIC: ' + (Get-ResourceNameFromId $nc.Id))
            }
            $sumText = if ($targets.Count -gt 0) { ($targets | Select-Object -First 4) -join ', ' } else { 'None' }
            if ($targets.Count -gt 4) { $sumText += (' (+{0} more)' -f ($targets.Count - 4)) }
            $nsgAttachSummary[$gKey] = $sumText
            $nsgSummaries.Add([PSCustomObject]@{
                Name = [string]$g.Name; ResourceGroupName = [string]$g.ResourceGroupName; Location = [string]$g.Location
                Id = [string]$g.Id; AttachedSubnetCount = $snList.Count; AttachedNicCount = $ncList.Count
                CustomRuleCount = @($g.SecurityRules).Count; HasPublicIp = $hasPip; AttachedToSummary = $sumText
            })
            foreach ($rule in @($g.SecurityRules)) {
                $nsgRuleInputs.Add([PSCustomObject]@{
                    NsgName               = [string]$g.Name
                    NsgId                 = [string]$g.Id
                    ResourceGroupName     = [string]$g.ResourceGroupName
                    RuleName              = [string]$rule.Name
                    Priority              = [int]$rule.Priority
                    Direction             = [string]$rule.Direction
                    Access                = [string]$rule.Access
                    Protocol              = [string]$rule.Protocol
                    SourceAddressPrefix   = [string]$rule.SourceAddressPrefix
                    SourceAddressPrefixes = @($rule.SourceAddressPrefixes)
                    DestinationPortRange  = [string]$rule.DestinationPortRange
                    DestinationPortRanges = @($rule.DestinationPortRanges)
                    IsAttached            = ($snList.Count -gt 0 -or $ncList.Count -gt 0)
                    HasPublicIp           = $hasPip
                    AttachedToSummary     = $sumText
                })
            }
        }

        # --- AUDITOR 2: Azure VM Inventory ---
        $subVmRecords = New-Object System.Collections.Generic.List[object]
        $vmSizeCache = @{}
        if ($needCompute -and $hasCompute) {
            try {
                Write-AuditLog -Level 'INFO' -Category 'Compute' -Message ('[{0}] Collecting VMs, Disks, Snapshots...' -f $subName)
                $rawVms   = @(Get-AzVM -DefaultProfile $subProfile -ErrorAction Stop)
                $rawDisks = @(Get-AzDisk -DefaultProfile $subProfile -ErrorAction Stop)
                $rawSnaps = @(Get-AzSnapshot -DefaultProfile $subProfile -ErrorAction Stop)
                $rawAvs   = @(Get-AzAvailabilitySet -DefaultProfile $subProfile -ErrorAction SilentlyContinue)
            } catch {
                Write-AuditLog -Level 'WARN' -Category 'Compute' -Message ('[{0}] Partial/failed compute inventory: {1}' -f $subName, (Get-AuditErrorText $_))
                $subStatus = 'Partial'
            }

            $vmStatusMap = @{}
            if ($Options.RunVmInventory -and $rawVms.Count -gt 0) {
                try {
                    $statusList = @(Get-AzVM -Status -DefaultProfile $subProfile -ErrorAction Stop)
                    foreach ($st in $statusList) {
                        $vmStatusMap[([string]$st.Id).ToLowerInvariant()] = [string]$st.PowerState
                    }
                } catch {
                    Write-AuditLog -Level 'WARN' -Category 'Compute' -Message ('[{0}] Could not retrieve VM power states: {1}' -f $subName, (Get-AuditErrorText $_))
                }
            }

            $diskById = @{}
            foreach ($d in $rawDisks) { $diskById[([string]$d.Id).ToLowerInvariant()] = $d }

            foreach ($vm in $rawVms) {
                Test-AuditCancelled
                $vmKey = ([string]$vm.Id).ToLowerInvariant()
                $loc = [string]$vm.Location
                $sizeName = if ($vm.HardwareProfile -and $vm.HardwareProfile.VmSize) { [string]$vm.HardwareProfile.VmSize } else { 'Unknown' }

                # Lookup vCPU & RAM per location (cached)
                $vCpus = $null; $memGb = $null
                if ($Options.RunVmInventory -and $loc) {
                    if (-not $vmSizeCache.ContainsKey($loc)) {
                        try {
                            $locSizes = @{}
                            foreach ($sz in @(Get-AzVMSize -Location $loc -DefaultProfile $subProfile -ErrorAction Stop)) {
                                $locSizes[$sz.Name] = @{ Cpus = $sz.NumberOfCores; RamGB = [Math]::Round($sz.MemoryInMB / 1024, 1) }
                            }
                            $vmSizeCache[$loc] = $locSizes
                        } catch {
                            $vmSizeCache[$loc] = @{}
                        }
                    }
                    if ($vmSizeCache[$loc].ContainsKey($sizeName)) {
                        $vCpus = $vmSizeCache[$loc][$sizeName].Cpus
                        $memGb = $vmSizeCache[$loc][$sizeName].RamGB
                    }
                }

                $pState = if ($vmStatusMap.ContainsKey($vmKey)) {
                    ($vmStatusMap[$vmKey] -replace '^VM\s+', '').ToLowerInvariant()
                } else { 'unknown' }

                $osType = if ($vm.StorageProfile.OsDisk -and $vm.StorageProfile.OsDisk.OsType) { [string]$vm.StorageProfile.OsDisk.OsType } else { 'Unknown' }
                $img = $vm.StorageProfile.ImageReference
                $osOffer = if ($img -and $img.Offer) { ('{0} {1}' -f $img.Offer, $img.Sku).Trim() } else { 'Custom/Disk' }
                $osDiskObj = $vm.StorageProfile.OsDisk
                $isUnmanaged = ($osDiskObj -and $null -ne $osDiskObj.Vhd -and [string]::IsNullOrWhiteSpace([string]$osDiskObj.ManagedDisk.Id))
                $osDiskName = if ($osDiskObj) { [string]$osDiskObj.Name } else { 'Unknown' }
                $osDiskSize = if ($osDiskObj -and $osDiskObj.DiskSizeGB) { [double]$osDiskObj.DiskSizeGB } else { 0 }
                $osDiskSku  = 'Unknown'
                if ($osDiskObj -and $osDiskObj.ManagedDisk -and $osDiskObj.ManagedDisk.Id) {
                    $mdKey = ([string]$osDiskObj.ManagedDisk.Id).ToLowerInvariant()
                    if ($diskById.ContainsKey($mdKey)) {
                        $osDiskSku = [string]$diskById[$mdKey].Sku.Name
                        if ($osDiskSize -eq 0) { $osDiskSize = [double]$diskById[$mdKey].DiskSizeGB }
                    } elseif ($osDiskObj.ManagedDisk.StorageAccountType) {
                        $osDiskSku = [string]$osDiskObj.ManagedDisk.StorageAccountType
                    }
                }

                $dataDisks = @($vm.StorageProfile.DataDisks)
                $dataTotalGb = 0.0
                foreach ($dd in $dataDisks) {
                    if ($dd.DiskSizeGB) { $dataTotalGb += [double]$dd.DiskSizeGB }
                    elseif ($dd.ManagedDisk -and $dd.ManagedDisk.Id -and $diskById.ContainsKey(([string]$dd.ManagedDisk.Id).ToLowerInvariant())) {
                        $dataTotalGb += [double]$diskById[([string]$dd.ManagedDisk.Id).ToLowerInvariant()].DiskSizeGB
                    }
                }

                $privIps = New-Object System.Collections.Generic.List[string]
                $pubIps  = New-Object System.Collections.Generic.List[string]
                $vnets   = New-Object System.Collections.Generic.List[string]
                $subnets = New-Object System.Collections.Generic.List[string]
                $nsgs    = New-Object System.Collections.Generic.List[string]
                foreach ($nRef in @($vm.NetworkProfile.NetworkInterfaces)) {
                    $nk = ([string]$nRef.Id).ToLowerInvariant()
                    if ($nicById.ContainsKey($nk)) {
                        $nic = $nicById[$nk]
                        if ($nic.NetworkSecurityGroup -and $nic.NetworkSecurityGroup.Id) {
                            $nn = Get-ResourceNameFromId $nic.NetworkSecurityGroup.Id
                            if (-not $nsgs.Contains($nn)) { $nsgs.Add($nn) }
                        }
                        foreach ($ic in @($nic.IpConfigurations)) {
                            if ($ic.PrivateIpAddress) { $privIps.Add([string]$ic.PrivateIpAddress) }
                            if ($ic.PublicIpAddress -and $ic.PublicIpAddress.Id) {
                                $pk = ([string]$ic.PublicIpAddress.Id).ToLowerInvariant()
                                if ($pipById.ContainsKey($pk)) {
                                    $po = $pipById[$pk]
                                    $pubIps.Add(('{0} ({1})' -f $(if ($po.IpAddress) { $po.IpAddress } else { 'Dynamic' }), $po.Name))
                                } else {
                                    $pubIps.Add((Get-ResourceNameFromId $ic.PublicIpAddress.Id))
                                }
                            }
                            if ($ic.Subnet -and $ic.Subnet.Id) {
                                $snId = [string]$ic.Subnet.Id
                                $snKey = $snId.ToLowerInvariant()
                                $snName = Get-ResourceNameFromId $snId
                                if (-not $subnets.Contains($snName)) { $subnets.Add($snName) }
                                if ($snId -match '/virtualNetworks/([^/]+)') {
                                    if (-not $vnets.Contains($Matches[1])) { $vnets.Add($Matches[1]) }
                                }
                                if ($subnetToNsg.ContainsKey($snKey)) {
                                    $snNsg = $subnetToNsg[$snKey]
                                    if (-not $nsgs.Contains($snNsg)) { $nsgs.Add($snNsg) }
                                }
                            }
                        }
                    }
                }

                $msi = if ($vm.Identity -and $vm.Identity.Type) { [string]$vm.Identity.Type } else { 'None' }
                $bootDiag = ($vm.DiagnosticsProfile -and $vm.DiagnosticsProfile.BootDiagnostics -and [bool]$vm.DiagnosticsProfile.BootDiagnostics.Enabled)
                $encHost = ($vm.SecurityProfile -and [bool]$vm.SecurityProfile.EncryptionAtHost)
                $tagStr = if ($vm.Tags -and $vm.Tags.Count -gt 0) {
                    (@($vm.Tags.GetEnumerator() | ForEach-Object { '{0}={1}' -f $_.Key, $_.Value }) -join '; ')
                } else { '' }

                $rec = [PSCustomObject]@{
                    SubscriptionName       = $subName
                    SubscriptionId         = $subId
                    ResourceGroup          = [string]$vm.ResourceGroupName
                    VmName                 = [string]$vm.Name
                    Location               = $loc
                    VmSize                 = $sizeName
                    vCpus                  = $vCpus
                    MemoryGB               = $memGb
                    OsType                 = $osType
                    OsOffer                = $osOffer
                    PowerState             = $pState
                    Zone                   = if ($vm.Zones -and $vm.Zones.Count -gt 0) { ($vm.Zones -join ',') } else { 'None' }
                    AvailabilitySet        = if ($vm.AvailabilitySetReference -and $vm.AvailabilitySetReference.Id) { Get-ResourceNameFromId $vm.AvailabilitySetReference.Id } else { 'None' }
                    OsDiskName             = $osDiskName
                    OsDiskSizeGB           = $osDiskSize
                    OsDiskSku              = $osDiskSku
                    DataDiskCount          = $dataDisks.Count
                    DataDiskTotalGB        = $dataTotalGb
                    IsUnmanagedDisk        = $isUnmanaged
                    DiskEncryptedHostOrAde = $encHost
                    PrivateIps             = if ($privIps.Count -gt 0) { $privIps -join ', ' } else { 'None' }
                    PublicIps              = if ($pubIps.Count -gt 0) { $pubIps -join ', ' } else { 'None' }
                    VNet                   = if ($vnets.Count -gt 0) { $vnets -join ', ' } else { 'None' }
                    Subnet                 = if ($subnets.Count -gt 0) { $subnets -join ', ' } else { 'None' }
                    NsgName                = if ($nsgs.Count -gt 0) { $nsgs -join ', ' } else { 'None' }
                    ManagedIdentity        = $msi
                    BootDiagnosticsEnabled = [bool]$bootDiag
                    Tags                   = $tagStr
                    ResourceId             = [string]$vm.Id
                }
                $subVmRecords.Add($rec)
                if ($Options.RunVmInventory) { $allVms.Add($rec) }
            }
            if ($Options.RunVmInventory) {
                foreach ($f in (Invoke-VmHygieneEvaluation -VmRecords $subVmRecords.ToArray())) { $allFindings.Add($f) }
            }
        } elseif ($needCompute -and -not $hasCompute) {
            $note = 'Az.Compute not installed; VM Inventory, Disk, and Snapshot checks skipped.'
            if (-not $modNotes.Contains($note)) { $modNotes.Add($note) }
        }

        # --- AUDITOR 1: Unused Resource Detector ---
        if ($Options.RunUnused) {
            Test-AuditCancelled
            if ($hasResources) {
                try {
                    $allRgs = @(Get-AzResourceGroup -DefaultProfile $subProfile -ErrorAction Stop)
                    $resCounts = @{}
                    foreach ($res in @(Get-AzResource -DefaultProfile $subProfile -ErrorAction Stop)) {
                        $rgK = ([string]$res.ResourceGroupName).ToLowerInvariant()
                        if ($resCounts.ContainsKey($rgK)) { $resCounts[$rgK]++ } else { $resCounts[$rgK] = 1 }
                    }
                    $rawRgs = @($allRgs | ForEach-Object {
                        $rgK = ([string]$_.ResourceGroupName).ToLowerInvariant()
                        [PSCustomObject]@{
                            Name          = [string]$_.ResourceGroupName
                            Location      = [string]$_.Location
                            ResourceCount = if ($resCounts.ContainsKey($rgK)) { $resCounts[$rgK] } else { 0 }
                            Id            = [string]$_.ResourceId
                        }
                    })
                } catch {
                    Write-AuditLog -Level 'WARN' -Category 'Unused' -Message ('[{0}] Empty RG scan failed: {1}' -f $subName, (Get-AuditErrorText $_))
                }
            }

            $diskIdMap = @{}
            foreach ($d in $rawDisks) { $diskIdMap[([string]$d.Id).ToLowerInvariant()] = $true }

            $diskInputs = @($rawDisks | ForEach-Object {
                [PSCustomObject]@{
                    Name = [string]$_.Name; ResourceGroupName = [string]$_.ResourceGroupName; Location = [string]$_.Location
                    DiskState = [string]$_.DiskState; ManagedBy = [string]$_.ManagedBy; SkuName = [string]$_.Sku.Name
                    DiskSizeGB = [double]$_.DiskSizeGB; TimeCreated = $_.TimeCreated; Id = [string]$_.Id
                }
            })
            $nicInputs = @($rawNics | ForEach-Object {
                $privIp = if ($_.IpConfigurations -and $_.IpConfigurations.Count -gt 0) { [string]$_.IpConfigurations[0].PrivateIpAddress } else { '' }
                $pubId  = if ($_.IpConfigurations -and $_.IpConfigurations.Count -gt 0 -and $_.IpConfigurations[0].PublicIpAddress) { [string]$_.IpConfigurations[0].PublicIpAddress.Id } else { '' }
                [PSCustomObject]@{
                    Name = [string]$_.Name; ResourceGroupName = [string]$_.ResourceGroupName; Location = [string]$_.Location
                    VirtualMachineId = if ($_.VirtualMachine) { [string]$_.VirtualMachine.Id } else { '' }
                    PrivateEndpointId = if ($_.PrivateEndpoint) { [string]$_.PrivateEndpoint.Id } else { '' }
                    PrivateIp = $privIp; PublicIpId = $pubId; Id = [string]$_.Id
                }
            })
            $snapInputs = @($rawSnaps | ForEach-Object {
                [PSCustomObject]@{
                    Name = [string]$_.Name; ResourceGroupName = [string]$_.ResourceGroupName; Location = [string]$_.Location
                    SkuName = [string]$_.Sku.Name; DiskSizeGB = [double]$_.DiskSizeGB; TimeCreated = $_.TimeCreated
                    SourceResourceId = if ($_.CreationData) { [string]$_.CreationData.SourceResourceId } else { '' }
                    Id = [string]$_.Id
                }
            })
            $avInputs = @($rawAvs | ForEach-Object {
                [PSCustomObject]@{
                    Name = [string]$_.Name; ResourceGroupName = [string]$_.ResourceGroupName; Location = [string]$_.Location
                    VmCount = @($_.VirtualMachinesReferences).Count; Id = [string]$_.Id
                }
            })
            $lbInputs = @($rawLbs | ForEach-Object {
                $memCount = 0
                foreach ($bp in @($_.BackendAddressPools)) {
                    $memCount += @($bp.BackendIpConfigurations).Count + @($bp.LoadBalancerBackendAddresses).Count
                }
                [PSCustomObject]@{
                    Name = [string]$_.Name; ResourceGroupName = [string]$_.ResourceGroupName; Location = [string]$_.Location
                    SkuName = if ($_.Sku) { [string]$_.Sku.Name } else { 'Basic' }
                    FrontendCount = @($_.FrontendIpConfigurations).Count
                    BackendPoolCount = @($_.BackendAddressPools).Count
                    BackendMemberCount = $memCount
                    Id = [string]$_.Id
                }
            })

            $rtInputs = @()
            $natInputs = @()
            $aspInputs = @()
            if ($hasNetwork) {
                try {
                    $rtInputs = @(Get-AzRouteTable -DefaultProfile $subProfile -ErrorAction SilentlyContinue | ForEach-Object {
                        [PSCustomObject]@{ Name = [string]$_.Name; ResourceGroupName = [string]$_.ResourceGroupName; Location = [string]$_.Location; SubnetCount = @($_.Subnets).Count; RouteCount = @($_.Routes).Count; Id = [string]$_.Id }
                    })
                } catch { }
                try {
                    $natInputs = @(Get-AzNatGateway -DefaultProfile $subProfile -ErrorAction SilentlyContinue | ForEach-Object {
                        [PSCustomObject]@{ Name = [string]$_.Name; ResourceGroupName = [string]$_.ResourceGroupName; Location = [string]$_.Location; SubnetCount = @($_.Subnets).Count; Id = [string]$_.Id }
                    })
                } catch { }
            }
            if ($hasWeb) {
                try {
                    $aspInputs = @(Get-AzAppServicePlan -DefaultProfile $subProfile -ErrorAction SilentlyContinue | ForEach-Object {
                        [PSCustomObject]@{ Name = [string]$_.Name; ResourceGroupName = [string]$_.ResourceGroupName; Location = [string]$_.Location; Tier = [string]$_.Sku.Tier; SkuName = [string]$_.Sku.Name; NumberOfSites = [int]$_.NumberOfSites; Id = [string]$_.Id }
                    })
                } catch { }
            }

            $uRes = Invoke-UnusedResourceEvaluation -SubscriptionName $subName -SubscriptionId $subId `
                -Disks $diskInputs -PublicIps $pipObjects.ToArray() -Nics $nicInputs -Nsgs $nsgSummaries.ToArray() `
                -Snapshots $snapInputs -ResourceGroups $rawRgs -AvailabilitySets $avInputs -LoadBalancers $lbInputs `
                -RouteTables $rtInputs -NatGateways $natInputs -AppServicePlans $aspInputs `
                -VmRecords $subVmRecords.ToArray() -ExistingDiskIds $diskIdMap -SnapshotAgeDays ([int]$Options.SnapshotAgeDays) -DiskCostTable $diskCostTable
            foreach ($x in $uRes.UnusedResources) { $allUnused.Add($x) }
            foreach ($f in $uRes.Findings) { $allFindings.Add($f) }
        }

        # --- AUDITOR 3: Azure RBAC Auditor ---
        if ($Options.RunRbac) {
            Test-AuditCancelled
            if ($hasResources) {
                try {
                    Write-AuditLog -Level 'INFO' -Category 'RBAC' -Message ('[{0}] Collecting role assignments and custom roles...' -f $subName)
                    $rawAssign = @(Get-AzRoleAssignment -DefaultProfile $subProfile -IncludeClassicAdministrators -ErrorAction Stop)
                } catch {
                    try {
                        $rawAssign = @(Get-AzRoleAssignment -DefaultProfile $subProfile -ErrorAction Stop)
                    } catch {
                        Write-AuditLog -Level 'WARN' -Category 'RBAC' -Message ('[{0}] RBAC collection failed: {1}' -f $subName, (Get-AuditErrorText $_))
                        $rawAssign = @()
                        $subStatus = 'Partial'
                    }
                }

                $customRiskMap = @{}
                try {
                    foreach ($cr in @(Get-AzRoleDefinition -Custom -DefaultProfile $subProfile -ErrorAction Stop)) {
                        $acts = @($cr.Actions)
                        if ($acts -contains '*' -or ($acts | Where-Object { $_ -match '^Microsoft\.Authorization/(\*/Write|roleAssignments/write|\*)' })) {
                            $customRiskMap[$cr.Name] = @{ Level = 'Critical'; Reason = 'Custom role grants wildcard or RBAC write actions' }
                        } elseif ($acts | Where-Object { $_ -match '/\*$' -or $_ -match 'keys/list|listKeys' }) {
                            $customRiskMap[$cr.Name] = @{ Level = 'High'; Reason = 'Custom role grants wildcard or key-retrieval actions' }
                        }
                    }
                } catch { }

                $assignInputs = @($rawAssign | ForEach-Object {
                    $isCls = ($_.RoleDefinitionName -in @('CoAdministrator', 'ServiceAdministrator')) -and ([string]$_.Scope -like '*subscriptions*')
                    [PSCustomObject]@{
                        DisplayName        = [string]$_.DisplayName
                        SignInName         = [string]$_.SignInName
                        ObjectType         = [string]$_.ObjectType
                        ObjectId           = [string]$_.ObjectId
                        RoleDefinitionName = [string]$_.RoleDefinitionName
                        Scope              = [string]$_.Scope
                        RoleAssignmentId   = [string]$_.RoleAssignmentId
                        IsClassicAdmin     = $isCls
                    }
                })
                $lockInputs = @()
                $rgGovInputs = @()
                try {
                    $lockInputs = @(Get-AzResourceLock -DefaultProfile $subProfile -ErrorAction SilentlyContinue | ForEach-Object {
                        [PSCustomObject]@{ Name = [string]$_.Name; ResourceGroupName = [string]$_.ResourceGroupName; Level = [string]$_.Properties.Level; Scope = [string]$_.ResourceId }
                    })
                } catch { }
                try {
                    $rgGovInputs = @(Get-AzResourceGroup -DefaultProfile $subProfile -ErrorAction SilentlyContinue | ForEach-Object {
                        [PSCustomObject]@{ Name = [string]$_.ResourceGroupName; Tags = $_.Tags; Id = [string]$_.ResourceId }
                    })
                } catch { }

                $pimMap = @{}
                if (Get-Command Get-AzRoleEligibilityScheduleInstance -ErrorAction SilentlyContinue) {
                    try {
                        foreach ($peItem in @(Get-AzRoleEligibilityScheduleInstance -Scope ('/subscriptions/{0}' -f $subId) -DefaultProfile $subProfile -ErrorAction Stop)) {
                            $pk = ('{0}|{1}|{2}' -f $peItem.PrincipalId, $peItem.RoleDefinitionDisplayName, $peItem.Scope).ToLowerInvariant()
                            $pimMap[$pk] = $true
                        }
                    } catch { }
                }

                $rRes = Invoke-RbacEvaluation -SubscriptionName $subName -SubscriptionId $subId -Assignments $assignInputs `
                    -ResourceLocks $lockInputs -ResourceGroupsForGov $rgGovInputs -PimEligibleMap $pimMap -CustomRoleRiskMap $customRiskMap
                foreach ($x in $rRes.Assignments) { $allRbac.Add($x) }
                foreach ($f in $rRes.Findings) { $allFindings.Add($f) }
            } else {
                $note = 'Az.Resources not installed; RBAC Auditor skipped.'
                if (-not $modNotes.Contains($note)) { $modNotes.Add($note) }
            }
        }

        # --- AUDITOR 4: Public Exposure Auditor ---
        if ($Options.RunPublicExposure) {
            Test-AuditCancelled
            $exposedNoNsg = New-Object System.Collections.Generic.List[object]
            foreach ($nic in $rawNics) {
                $hasPip = $false; $pipAddr = ''
                $subnetId = ''
                foreach ($ic in @($nic.IpConfigurations)) {
                    if ($ic.PublicIpAddress -and $ic.PublicIpAddress.Id) {
                        $hasPip = $true
                        $pk = ([string]$ic.PublicIpAddress.Id).ToLowerInvariant()
                        if ($pipById.ContainsKey($pk)) { $pipAddr = $pipById[$pk].IpAddress }
                    }
                    if ($ic.Subnet -and $ic.Subnet.Id) { $subnetId = ([string]$ic.Subnet.Id).ToLowerInvariant() }
                }
                if ($hasPip) {
                    $hasNicNsg = ($null -ne $nic.NetworkSecurityGroup -and -not [string]::IsNullOrWhiteSpace([string]$nic.NetworkSecurityGroup.Id))
                    $hasSnNsg  = ($subnetId -and $subnetToNsg.ContainsKey($subnetId))
                    if (-not $hasNicNsg -and -not $hasSnNsg) {
                        $vmN = if ($nic.VirtualMachine -and $nic.VirtualMachine.Id) { Get-ResourceNameFromId $nic.VirtualMachine.Id } else { 'None' }
                        $exposedNoNsg.Add([PSCustomObject]@{
                            Name = [string]$nic.Name; ResourceGroupName = [string]$nic.ResourceGroupName
                            PrivateIp = if ($nic.IpConfigurations.Count -gt 0) { [string]$nic.IpConfigurations[0].PrivateIpAddress } else { '' }
                            PublicIpAddress = if ($pipAddr) { $pipAddr } else { 'Assigned' }; VmName = $vmN; Id = [string]$nic.Id
                        })
                    }
                }
            }

            # Optional supplementary PaaS public exposure checks
            $paasList = New-Object System.Collections.Generic.List[object]
            if ($hasSql) {
                try {
                    foreach ($sql in @(Get-AzSqlServer -DefaultProfile $subProfile -ErrorAction Stop)) {
                        if ($sql.PublicNetworkAccess -ne 'Disabled') {
                            $fws = @(Get-AzSqlServerFirewallRule -ResourceGroupName $sql.ResourceGroupName -ServerName $sql.ServerName -DefaultProfile $subProfile -ErrorAction SilentlyContinue)
                            $wide = @($fws | Where-Object { ($_.StartIpAddress -eq '0.0.0.0' -and $_.EndIpAddress -eq '255.255.255.255') -or ($_.StartIpAddress -eq '0.0.0.0' -and $_.EndIpAddress -eq '0.0.0.0') })
                            if ($wide.Count -gt 0) {
                                $paasList.Add([PSCustomObject]@{
                                    Name = [string]$sql.ServerName; ResourceGroupName = [string]$sql.ResourceGroupName
                                    ResourceType = 'Microsoft.Sql/servers'; Category = 'PaaS Public Access'
                                    Severity = if ($wide | Where-Object { $_.EndIpAddress -eq '255.255.255.255' }) { 'Critical' } else { 'High' }
                                    Issue = 'Azure SQL Server allows wide public firewall access'
                                    Details = ('PublicNetworkAccess={0}; Broad rule(s): {1}' -f $sql.PublicNetworkAccess, (($wide | ForEach-Object { $_.FirewallRuleName }) -join ', '))
                                    Recommendation = 'Disable public network access and use Private Endpoint or narrow client IPs.'
                                    CisRef = 'CIS 4.x'; Id = [string]$sql.ResourceId
                                })
                            }
                        }
                    }
                } catch { }
            }
            if ($hasKv) {
                try {
                    foreach ($kv in @(Get-AzKeyVault -DefaultProfile $subProfile -ErrorAction Stop)) {
                        $kvFull = Get-AzKeyVault -VaultName $kv.VaultName -ResourceGroupName $kv.ResourceGroupName -DefaultProfile $subProfile -ErrorAction SilentlyContinue
                        if ($kvFull -and $kvFull.PublicNetworkAccess -ne 'Disabled' -and $kvFull.NetworkAcls -and $kvFull.NetworkAcls.DefaultAction -eq 'Allow') {
                            $paasList.Add([PSCustomObject]@{
                                Name = [string]$kv.VaultName; ResourceGroupName = [string]$kv.ResourceGroupName
                                ResourceType = 'Microsoft.KeyVault/vaults'; Category = 'PaaS Public Access'
                                Severity = 'Medium'; Issue = 'Key Vault network ACL default action is Allow'
                                Details = ('PublicNetworkAccess={0}; DefaultAction=Allow.' -f $kvFull.PublicNetworkAccess)
                                Recommendation = 'Restrict Key Vault firewall to trusted VNets/IPs or Private Endpoints.'
                                CisRef = 'CIS 8.x'; Id = [string]$kvFull.ResourceId
                            })
                        }
                    }
                } catch { }
            }

            if ($hasWeb) {
                try {
                    foreach ($app in @(Get-AzWebApp -DefaultProfile $subProfile -ErrorAction Stop)) {
                        $sc = $app.SiteConfig
                        $issuesWeb = New-Object System.Collections.Generic.List[string]
                        if (-not $app.HttpsOnly) { $issuesWeb.Add('HttpsOnly=False') }
                        if ($sc -and $sc.MinTlsVersion -and $sc.MinTlsVersion -notin @('1.2', '1.3')) { $issuesWeb.Add("MinTls=$($sc.MinTlsVersion)") }
                        if ($sc -and $sc.FtpsState -eq 'AllAllowed') { $issuesWeb.Add('FtpsState=AllAllowed') }
                        if ($sc -and $sc.PublicNetworkAccess -ne 'Disabled') { $issuesWeb.Add('PublicNetworkAccess=Enabled') }
                        if ($issuesWeb.Count -ge 2 -or ($issuesWeb -contains 'HttpsOnly=False') -or ($issuesWeb -contains 'FtpsState=AllAllowed')) {
                            $sevWeb = if ($issuesWeb -contains 'HttpsOnly=False' -or $issuesWeb -contains 'FtpsState=AllAllowed') { 'High' } else { 'Medium' }
                            $paasList.Add([PSCustomObject]@{
                                Name = [string]$app.Name; ResourceGroupName = [string]$app.ResourceGroup
                                ResourceType = 'Microsoft.Web/sites'; Category = 'App Service Security'
                                Severity = $sevWeb; Issue = 'App Service / Function App has insecure web configuration'
                                Details = ($issuesWeb -join ', ')
                                Recommendation = 'Enable HTTPS-only, set MinTlsVersion=1.2, restrict FTPS to FtpsOnly/Disabled, and consider Private Endpoint.'
                                CisRef = 'CIS 9.x'; Id = [string]$app.Id
                            })
                        }
                    }
                } catch { }
            }

            if ($hasAcr) {
                try {
                    foreach ($acr in @(Get-AzContainerRegistry -DefaultProfile $subProfile -ErrorAction Stop)) {
                        $acrIssues = New-Object System.Collections.Generic.List[string]
                        if ($acr.AdminUserEnabled) { $acrIssues.Add('AdminUserEnabled=True') }
                        if ($acr.PublicNetworkAccess -ne 'Disabled') { $acrIssues.Add('PublicNetworkAccess=Enabled') }
                        if ($acrIssues.Count -gt 0) {
                            $paasList.Add([PSCustomObject]@{
                                Name = [string]$acr.Name; ResourceGroupName = [string]$acr.ResourceGroupName
                                ResourceType = 'Microsoft.ContainerRegistry/registries'; Category = 'ACR Exposure'
                                Severity = if ($acr.AdminUserEnabled) { 'High' } else { 'Medium' }
                                Issue = 'Azure Container Registry has Admin User or public access enabled'
                                Details = ($acrIssues -join ', ')
                                Recommendation = 'Disable Admin User, use Entra ID/Managed Identity, and restrict via Private Endpoint.'
                                CisRef = 'CIS 7.x'; Id = [string]$acr.Id
                            })
                        }
                    }
                } catch { }
            }
            if ($hasCosmos) {
                try {
                    foreach ($cdb in @(Get-AzCosmosDBAccount -DefaultProfile $subProfile -ErrorAction Stop)) {
                        $cdbIssues = New-Object System.Collections.Generic.List[string]
                        if ($cdb.PublicNetworkAccess -ne 'Disabled') { $cdbIssues.Add('PublicNetworkAccess=Enabled') }
                        if (-not $cdb.DisableLocalAuth) { $cdbIssues.Add('LocalAuthEnabled=True') }
                        if ($cdbIssues.Count -gt 0) {
                            $paasList.Add([PSCustomObject]@{
                                Name = [string]$cdb.Name; ResourceGroupName = [string]$cdb.ResourceGroupName
                                ResourceType = 'Microsoft.DocumentDB/databaseAccounts'; Category = 'Cosmos DB Exposure'
                                Severity = if ($cdb.PublicNetworkAccess -ne 'Disabled' -and -not $cdb.DisableLocalAuth) { 'High' } else { 'Medium' }
                                Issue = 'Cosmos DB account has public network access or local key auth enabled'
                                Details = ($cdbIssues -join ', ')
                                Recommendation = 'Disable local auth (use Entra ID RBAC) and restrict public network access.'
                                CisRef = 'CIS 4.x'; Id = [string]$cdb.Id
                            })
                        }
                    }
                } catch { }
            }
            if ($hasAks) {
                try {
                    foreach ($aks in @(Get-AzAksCluster -DefaultProfile $subProfile -ErrorAction Stop)) {
                        $isPriv = ($aks.ApiServerAccessProfile -and [bool]$aks.ApiServerAccessProfile.EnablePrivateCluster)
                        $hasRanges = ($aks.ApiServerAccessProfile -and $aks.ApiServerAccessProfile.AuthorizedIpRanges -and $aks.ApiServerAccessProfile.AuthorizedIpRanges.Count -gt 0)
                        if (-not $isPriv -and -not $hasRanges) {
                            $paasList.Add([PSCustomObject]@{
                                Name = [string]$aks.Name; ResourceGroupName = [string]$aks.ResourceGroupName
                                ResourceType = 'Microsoft.ContainerService/managedClusters'; Category = 'AKS Exposure'
                                Severity = 'High'
                                Issue = 'AKS API server is publicly reachable without authorized IP ranges'
                                Details = ('EnablePrivateCluster={0}, AuthorizedIpRanges=None.' -f $isPriv)
                                Recommendation = 'Enable private cluster or configure ApiServerAccessProfile.AuthorizedIpRanges.'
                                CisRef = 'CIS 7.x'; Id = [string]$aks.Id
                            })
                        }
                    }
                } catch { }
            }

            $peRes = Invoke-PublicExposureEvaluation -SubscriptionName $subName -SubscriptionId $subId `
                -PublicIps $pipObjects.ToArray() -NsgRules $nsgRuleInputs.ToArray() -Nsgs $nsgSummaries.ToArray() `
                -ExposedNicsWithoutNsg $exposedNoNsg.ToArray() -PaasExposures $paasList.ToArray()
            foreach ($x in $peRes.RiskyNsgRules) { $allNsgRules.Add($x) }
            foreach ($f in $peRes.Findings) { $allFindings.Add($f) }
        }

        # --- AUDITOR 5: Storage Security Auditor ---
        if ($Options.RunStorage) {
            Test-AuditCancelled
            if ($hasStorage) {
                try {
                    Write-AuditLog -Level 'INFO' -Category 'Storage' -Message ('[{0}] Auditing storage accounts...' -f $subName)
                    $rawSa = @(Get-AzStorageAccount -DefaultProfile $subProfile -ErrorAction Stop)
                    $saInputs = New-Object System.Collections.Generic.List[object]
                    foreach ($sa in $rawSa) {
                        Test-AuditCancelled
                        $pubContNames = @()
                        $contStatus = if ($sa.AllowBlobPublicAccess) { 'Checked' } else { 'Disabled at account' }
                        if ($sa.AllowBlobPublicAccess) {
                            try {
                                $sCtx = $sa.Context
                                $conts = @(Get-AzStorageContainer -Context $sCtx -ErrorAction Stop)
                                $pubContNames = @($conts | Where-Object { $_.PublicAccess -and $_.PublicAccess -ne 'Off' } | ForEach-Object { '{0} ({1})' -f $_.Name, $_.PublicAccess })
                                $contStatus = if ($pubContNames.Count -gt 0) { 'Public found' } else { 'Checked (0 public)' }
                            } catch {
                                $contStatus = 'Access/Firewall restricted'
                            }
                        }
                        $softDel = $null; $ver = $null; $hasWildCors = $false
                        try {
                            $bsp = Get-AzStorageBlobServiceProperty -ResourceGroupName $sa.ResourceGroupName -StorageAccountName $sa.StorageAccountName -DefaultProfile $subProfile -ErrorAction Stop
                            if ($bsp) {
                                $softDel = [bool]$bsp.DeleteRetentionPolicy.Enabled
                                $ver     = [bool]$bsp.IsVersioningEnabled
                                if ($bsp.Cors -and $bsp.Cors.CorsRules) {
                                    foreach ($cr in $bsp.Cors.CorsRules) {
                                        if ($cr.AllowedOrigins -contains '*') { $hasWildCors = $true }
                                    }
                                }
                            }
                        } catch { }
                        $hasSasPolicy = ($null -ne $sa.SasPolicy -and -not [string]::IsNullOrWhiteSpace([string]$sa.SasPolicy.SasExpirationPeriod))

                        $hasWildIp = $false
                        if ($sa.NetworkRuleSet -and $sa.NetworkRuleSet.IpRules) {
                            foreach ($ir in $sa.NetworkRuleSet.IpRules) {
                                if ($ir.IPAddressOrRange -in @('0.0.0.0/0', '*')) { $hasWildIp = $true }
                            }
                        }

                        $saInputs.Add([PSCustomObject]@{
                            Name                            = [string]$sa.StorageAccountName
                            ResourceGroupName               = [string]$sa.ResourceGroupName
                            Location                        = [string]$sa.Location
                            Kind                            = [string]$sa.Kind
                            SkuName                         = [string]$sa.Sku.Name
                            EnableHttpsTrafficOnly          = [bool]$sa.EnableHttpsTrafficOnly
                            MinimumTlsVersion               = [string]$sa.MinimumTlsVersion
                            AllowBlobPublicAccess           = if ($null -eq $sa.AllowBlobPublicAccess) { $false } else { [bool]$sa.AllowBlobPublicAccess }
                            PublicContainerNames            = $pubContNames
                            ContainerCheckStatus            = $contStatus
                            AllowSharedKeyAccess            = $sa.AllowSharedKeyAccess
                            DefaultToOAuthAuthentication    = [bool]$sa.DefaultToOAuthAuthentication
                            PublicNetworkAccess             = [string]$sa.PublicNetworkAccess
                            NetworkDefaultAction            = if ($sa.NetworkRuleSet) { [string]$sa.NetworkRuleSet.DefaultAction } else { 'Allow' }
                            PrivateEndpointCount            = @($sa.PrivateEndpointConnections).Count
                            AllowCrossTenantReplication     = [bool]$sa.AllowCrossTenantReplication
                            KeySource                       = if ($sa.Encryption) { [string]$sa.Encryption.KeySource } else { 'Microsoft.Storage' }
                            RequireInfrastructureEncryption = if ($sa.Encryption) { [bool]$sa.Encryption.RequireInfrastructureEncryption } else { $false }
                            BlobSoftDeleteEnabled           = $softDel
                            BlobVersioningEnabled           = $ver
                            IsSftpEnabled                   = [bool]$sa.EnableSftp
                            IsNfsV3Enabled                  = [bool]$sa.EnableNfsV3
                            HasWildcardIpRule               = $hasWildIp
                            HasWildcardCors                 = $hasWildCors
                            HasSasExpirationPolicy          = $hasSasPolicy
                            Id                              = [string]$sa.Id
                        })
                    }
                    $stRes = Invoke-StorageSecurityEvaluation -SubscriptionName $subName -SubscriptionId $subId -StorageAccounts $saInputs.ToArray()
                    foreach ($x in $stRes.StorageAccounts) { $allStorage.Add($x) }
                    foreach ($f in $stRes.Findings) { $allFindings.Add($f) }
                } catch {
                    Write-AuditLog -Level 'WARN' -Category 'Storage' -Message ('[{0}] Storage audit failed: {1}' -f $subName, (Get-AuditErrorText $_))
                    $subStatus = 'Partial'
                }
            } else {
                $note = 'Az.Storage not installed; Storage Security Auditor skipped.'
                if (-not $modNotes.Contains($note)) { $modNotes.Add($note) }
            }
        }

        $subSummary.Add([PSCustomObject]@{ Name = $subName; Id = $subId; Status = $subStatus })
    }

    Set-AuditProgress -Percent 98 -Status 'Finalizing risk posture score and findings...'
    $sortedFindings = @($allFindings.ToArray() | Sort-Object @{ Expression = { $_.SeverityRank }; Descending = $true }, Auditor, SubscriptionName, ResourceName)
    $exList = if ($Options.ContainsKey('Exceptions') -and $Options.Exceptions) { @($Options.Exceptions) } else { @() }
    $exRes = Apply-AuditExceptions -Findings $sortedFindings -Exceptions $exList
    $sortedFindings = @($exRes.Findings)
    foreach ($en in @($exRes.ExpiredNotes)) { $modNotes.Add($en) }
    $score = Get-AuditPostureScore -Findings $sortedFindings
    $estMonthlyWaste = [Math]::Round((($allUnused | Measure-Object -Property EstMonthlyCost -Sum).Sum), 2)

    return [PSCustomObject]@{
        IsDemo              = $false
        GeneratedLocal      = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        TenantId            = $tenantId
        Operator            = $Operator
        ToolVersion         = $script:ToolVersion
        SnapshotAgeDays     = [int]$Options.SnapshotAgeDays
        SuppressedCount     = [int]$exRes.SuppressedCount
        PricingSource       = $pricingSource
        Subscriptions       = $subSummary.ToArray()
        Posture             = $score
        TotalMonthlyWaste   = $estMonthlyWaste
        Findings            = $sortedFindings
        UnusedResources     = @($allUnused.ToArray() | Sort-Object @{ Expression = { $_.EstMonthlyCost }; Descending = $true }, ResourceType)
        VmInventory         = @($allVms.ToArray() | Sort-Object SubscriptionName, VmName)
        RbacAssignments     = @($allRbac.ToArray() | Sort-Object @{ Expression = { Get-AuditSeverityRank $_.RiskLevel }; Descending = $true }, SubscriptionName, PrincipalName)
        PublicIps           = @($allPips.ToArray() | Sort-Object SubscriptionName, Name)
        RiskyNsgRules       = @($allNsgRules.ToArray() | Sort-Object @{ Expression = { Get-AuditSeverityRank $_.Severity }; Descending = $true }, NsgName, Priority)
        StorageAccounts     = @($allStorage.ToArray() | Sort-Object @{ Expression = { Get-AuditSeverityRank $_.RiskLevel }; Descending = $true }, StorageAccountName)
        ModuleNotes         = $modNotes.ToArray()
    }
}

# ===================================================================================================
# HARDENED EXPORTS (HTML Executive Report, CSV Bundle, JSON Snapshot, Review-Only Remediation)
# ===================================================================================================
function ConvertTo-AuditMarkdownCell {
    <#
        Escapes untrusted text for safe inclusion inside GitHub-Flavored Markdown table cells.
        Neutralizes pipes, line breaks, and inline HTML angle brackets.
    #>
    [CmdletBinding()]
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return '' }
    $str = [string]$Value
    $str = $str -replace "`r`n|`r|`n", ' '
    $str = $str -replace '\|', '\|'
    $str = $str -replace '<', '&lt;'
    $str = $str -replace '>', '&gt;'
    return $str.Trim()
}

function New-AzureAuditMarkdownReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Model,
        [hashtable]$CurrencyInfo = $null
    )
    if ($null -eq $CurrencyInfo) { $CurrencyInfo = Resolve-AuditCurrencyInfo }
    $curCode = [string]$CurrencyInfo.Code
    $curSym  = [string]$CurrencyInfo.Symbol
    $curRate = [double]$CurrencyInfo.Rate
    $fmtMoney = { param([double]$Usd) Format-AuditMoney -Amount (Convert-AuditCurrencyFromUsd -UsdAmount $Usd -Rate $curRate -CurrencyCode $curCode) -Symbol $curSym -CurrencyCode $curCode }

    $p = $Model.Posture
    $sb = New-Object System.Text.StringBuilder
    $vmCount   = @($Model.VmInventory).Count
    $vmRunning = @($Model.VmInventory | Where-Object { $_.PowerState -eq 'running' }).Count
    $vmDealloc = @($Model.VmInventory | Where-Object { $_.PowerState -eq 'deallocated' }).Count
    $privRbac  = @($Model.RbacAssignments | Where-Object { $_.RiskLevel -in @('Critical', 'High') }).Count
    $saRisk    = @($Model.StorageAccounts | Where-Object { $_.RiskLevel -in @('Critical', 'High') }).Count
    $supCount  = if ($p.PSObject.Properties['Suppressed']) { [int]$p.Suppressed } else { 0 }

    $isMasked  = [bool]($Model.PSObject.Properties['IsMasked'] -and $Model.IsMasked)
    $priceSrc  = if ($Model.PSObject.Properties['PricingSource']) { [string]$Model.PricingSource } else { 'Heuristic USD' }

    if ($Model.IsDemo) {
        $null = $sb.AppendLine('> **DEMO DATA** — Synthetic multi-subscription Azure estate generated for offline evaluation.')
        $null = $sb.AppendLine('')
    }
    if ($isMasked) {
        $null = $sb.AppendLine('> **PII MASKED** — Principal names, emails, tenant ID, and subscription IDs are replaced with salted SHA-256 pseudonyms.')
        $null = $sb.AppendLine('')
    }

    $null = $sb.AppendLine('# Azure Infrastructure Audit & Security Posture Report')
    $null = $sb.AppendLine('')
    $null = $sb.AppendLine(('**Tenant:** `{0}` | **Subscriptions:** {1} | **Currency:** {2} | **Generated:** {3} | **Tool:** v{4} | **Posture:** Read-Only' -f `
        (ConvertTo-AuditMarkdownCell $Model.TenantId), @($Model.Subscriptions).Count,
        (ConvertTo-AuditMarkdownCell $curCode),
        (ConvertTo-AuditMarkdownCell $Model.GeneratedLocal), (ConvertTo-AuditMarkdownCell $Model.ToolVersion)))
    $null = $sb.AppendLine('')
    $null = $sb.AppendLine(('**Operator:** {0}' -f (ConvertTo-AuditMarkdownCell $Model.Operator)))
    $null = $sb.AppendLine('')

    # Executive KPIs
    $null = $sb.AppendLine('## Executive Summary')
    $null = $sb.AppendLine('')
    $null = $sb.AppendLine('| Metric | Value | Notes |')
    $null = $sb.AppendLine('| :--- | ---: | :--- |')
    $null = $sb.AppendLine(('| **Posture Score** | **{0} / 100 ({1})** | Heuristic risk-weighted score{2} |' -f $p.Score, $p.Grade, $(if ($supCount -gt 0) { " ($supCount suppressed)" } else { '' })))
    $null = $sb.AppendLine(('| **Active Findings** | {0} | {1} Critical, {2} High, {3} Medium, {4} Low, {5} Info |' -f $p.Total, $p.Critical, $p.High, $p.Medium, $p.Low, $p.Info))
    $null = $sb.AppendLine(('| **Unused Resources** | {0} | Est. `{1}/mo` ({2}) waste |' -f @($Model.UnusedResources).Count, (& $fmtMoney ([double]$Model.TotalMonthlyWaste)), $curCode))
    $null = $sb.AppendLine(('| **Virtual Machines** | {0} | {1} running, {2} deallocated |' -f $vmCount, $vmRunning, $vmDealloc))
    $null = $sb.AppendLine(('| **Privileged RBAC** | {0} | {1} total role assignments |' -f $privRbac, @($Model.RbacAssignments).Count))
    $null = $sb.AppendLine(('| **Exposure & Storage** | {0} / {1} | Risky NSG rules / High-risk storage accounts |' -f @($Model.RiskyNsgRules).Count, $saRisk))
    $null = $sb.AppendLine('')

    # Findings by Severity
    $null = $sb.AppendLine('## Findings by Severity')
    $null = $sb.AppendLine('')
    $null = $sb.AppendLine('| Severity | Count | Distribution |')
    $null = $sb.AppendLine('| :--- | ---: | :--- |')
    $sevMax = [Math]::Max(1, (@($p.Critical, $p.High, $p.Medium, $p.Low, $p.Info) | Measure-Object -Maximum).Maximum)
    foreach ($sr in @(
        @{ Label = 'Critical'; Count = $p.Critical }
        @{ Label = 'High';     Count = $p.High }
        @{ Label = 'Medium';   Count = $p.Medium }
        @{ Label = 'Low';      Count = $p.Low }
        @{ Label = 'Info';     Count = $p.Info }
    )) {
        $barLen = [int][Math]::Round(($sr.Count / $sevMax) * 20)
        $bar = if ($barLen -gt 0) { ([string][char]0x2588) * $barLen } else { '' }
        $null = $sb.AppendLine(('| {0} | {1} | `{2}` |' -f $sr.Label, $sr.Count, $bar))
    }
    $null = $sb.AppendLine('')

    # Findings by Auditor
    $null = $sb.AppendLine('## Findings by Auditor Module')
    $null = $sb.AppendLine('')
    $null = $sb.AppendLine('| Auditor Module | Findings | Critical | High |')
    $null = $sb.AppendLine('| :--- | ---: | ---: | ---: |')
    foreach ($an in @('Unused Resource Detector', 'Azure VM Inventory', 'Azure RBAC Auditor', 'Public Exposure Auditor', 'Storage Security Auditor')) {
        $af = @($Model.Findings | Where-Object { $_.Auditor -eq $an })
        $ac = @($af | Where-Object { $_.Severity -eq 'Critical' }).Count
        $ah = @($af | Where-Object { $_.Severity -eq 'High' }).Count
        $null = $sb.AppendLine(('| {0} | {1} | {2} | {3} |' -f $an, $af.Count, $ac, $ah))
    }
    $null = $sb.AppendLine('')

    # Subscription Coverage
    $null = $sb.AppendLine('## Subscription Coverage')
    $null = $sb.AppendLine('')
    $null = $sb.AppendLine('| Subscription Name | Subscription ID | Status | Findings | Critical |')
    $null = $sb.AppendLine('| :--- | :--- | :--- | ---: | ---: |')
    foreach ($s in @($Model.Subscriptions)) {
        $fCnt = @($Model.Findings | Where-Object { $_.SubscriptionId -eq $s.Id }).Count
        $cCnt = @($Model.Findings | Where-Object { $_.SubscriptionId -eq $s.Id -and $_.Severity -eq 'Critical' }).Count
        $null = $sb.AppendLine(('| {0} | `{1}` | {2} | {3} | {4} |' -f `
            (ConvertTo-AuditMarkdownCell $s.Name), (ConvertTo-AuditMarkdownCell $s.Id),
            (ConvertTo-AuditMarkdownCell $s.Status), $fCnt, $cCnt))
    }
    $null = $sb.AppendLine('')

    # Top 50 Findings
    $null = $sb.AppendLine('## Prioritized Findings (Top 50)')
    $null = $sb.AppendLine('')
    if (@($Model.Findings).Count -eq 0) {
        $null = $sb.AppendLine('_No findings recorded._')
    } else {
        $null = $sb.AppendLine('| Severity | ID | Auditor | Subscription | Resource | Issue | Recommendation |')
        $null = $sb.AppendLine('| :--- | :--- | :--- | :--- | :--- | :--- | :--- |')
        foreach ($f in @($Model.Findings | Select-Object -First 50)) {
            $null = $sb.AppendLine(('| **{0}** | `{1}` | {2} | {3} | {4} | {5} | {6} |' -f `
                (ConvertTo-AuditMarkdownCell $f.Severity), (ConvertTo-AuditMarkdownCell $f.FindingId),
                (ConvertTo-AuditMarkdownCell $f.Auditor), (ConvertTo-AuditMarkdownCell $f.SubscriptionName),
                (ConvertTo-AuditMarkdownCell $f.ResourceName), (ConvertTo-AuditMarkdownCell $f.Issue),
                (ConvertTo-AuditMarkdownCell $f.Recommendation)))
        }
    }
    $null = $sb.AppendLine('')

    # Unused Resources (Top 30)
    $null = $sb.AppendLine('## Unused Resource Candidates (Top 30)')
    $null = $sb.AppendLine('')
    if (@($Model.UnusedResources).Count -eq 0) {
        $null = $sb.AppendLine('_No unused resources detected._')
    } else {
        $null = $sb.AppendLine('| Type | Resource Name | Subscription | Resource Group | Details | Est. / Mo |')
        $null = $sb.AppendLine('| :--- | :--- | :--- | :--- | :--- | ---: |')
        foreach ($u in @($Model.UnusedResources | Select-Object -First 30)) {
            $null = $sb.AppendLine(('| {0} | {1} | {2} | {3} | {4} | `{5}` |' -f `
                (ConvertTo-AuditMarkdownCell $u.ResourceType), (ConvertTo-AuditMarkdownCell $u.ResourceName),
                (ConvertTo-AuditMarkdownCell $u.SubscriptionName), (ConvertTo-AuditMarkdownCell $u.ResourceGroup),
                (ConvertTo-AuditMarkdownCell $u.Details), (& $fmtMoney ([double]$u.EstMonthlyCost))))
        }
    }
    $null = $sb.AppendLine('')

    # VM Inventory Summary (Top 30)
    $null = $sb.AppendLine('## Azure VM Inventory (Top 30)')
    $null = $sb.AppendLine('')
    if (@($Model.VmInventory).Count -eq 0) {
        $null = $sb.AppendLine('_No virtual machines inventoried._')
    } else {
        $null = $sb.AppendLine('| VM Name | Subscription | Power State | Size | OS | Private IP | Public IP | NSG |')
        $null = $sb.AppendLine('| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |')
        foreach ($vm in @($Model.VmInventory | Select-Object -First 30)) {
            $null = $sb.AppendLine(('| {0} | {1} | {2} | `{3}` | {4} | `{5}` | {6} | {7} |' -f `
                (ConvertTo-AuditMarkdownCell $vm.VmName), (ConvertTo-AuditMarkdownCell $vm.SubscriptionName),
                (ConvertTo-AuditMarkdownCell $vm.PowerState), (ConvertTo-AuditMarkdownCell $vm.VmSize),
                (ConvertTo-AuditMarkdownCell $vm.OsType), (ConvertTo-AuditMarkdownCell $vm.PrivateIps),
                (ConvertTo-AuditMarkdownCell $vm.PublicIps), (ConvertTo-AuditMarkdownCell $vm.NsgName)))
        }
    }
    $null = $sb.AppendLine('')

    # Privileged RBAC (Top 30)
    $null = $sb.AppendLine('## Privileged RBAC Assignments (Top 30)')
    $null = $sb.AppendLine('')
    $privList = @($Model.RbacAssignments | Where-Object { $_.RiskLevel -in @('Critical', 'High', 'Medium') } | Select-Object -First 30)
    if ($privList.Count -eq 0) {
        $null = $sb.AppendLine('_No privileged RBAC assignments flagged._')
    } else {
        $null = $sb.AppendLine('| Risk | Role | Principal | Type | Scope | Subscription | Flags |')
        $null = $sb.AppendLine('| :--- | :--- | :--- | :--- | :--- | :--- | :--- |')
        foreach ($rb in $privList) {
            $null = $sb.AppendLine(('| **{0}** | {1} | {2} | {3} | {4} | {5} | {6} |' -f `
                (ConvertTo-AuditMarkdownCell $rb.RiskLevel), (ConvertTo-AuditMarkdownCell $rb.RoleName),
                (ConvertTo-AuditMarkdownCell $rb.PrincipalName), (ConvertTo-AuditMarkdownCell $rb.ObjectType),
                (ConvertTo-AuditMarkdownCell $rb.ScopeLevel), (ConvertTo-AuditMarkdownCell $rb.SubscriptionName),
                (ConvertTo-AuditMarkdownCell $rb.Flags)))
        }
    }
    $null = $sb.AppendLine('')

    # Risky Inbound NSG Rules (Top 30)
    $null = $sb.AppendLine('## Risky Inbound NSG Rules (Top 30)')
    $null = $sb.AppendLine('')
    if (@($Model.RiskyNsgRules).Count -eq 0) {
        $null = $sb.AppendLine('_No risky inbound NSG rules detected._')
    } else {
        $null = $sb.AppendLine('| Severity | NSG | Rule | Dst Ports | Exposed Services | Effective Exposure |')
        $null = $sb.AppendLine('| :--- | :--- | :--- | :--- | :--- | :--- |')
        foreach ($nr in @($Model.RiskyNsgRules | Select-Object -First 30)) {
            $null = $sb.AppendLine(('| **{0}** | {1} | {2} | `{3}` | {4} | {5} |' -f `
                (ConvertTo-AuditMarkdownCell $nr.Severity), (ConvertTo-AuditMarkdownCell $nr.NsgName),
                (ConvertTo-AuditMarkdownCell $nr.RuleName), (ConvertTo-AuditMarkdownCell $nr.DestinationPorts),
                (ConvertTo-AuditMarkdownCell $nr.ExposedServices), (ConvertTo-AuditMarkdownCell $nr.ExposureState)))
        }
    }
    $null = $sb.AppendLine('')

    # Storage Account Security Matrix
    $null = $sb.AppendLine('## Storage Account Security Matrix')
    $null = $sb.AppendLine('')
    if (@($Model.StorageAccounts).Count -eq 0) {
        $null = $sb.AppendLine('_No storage accounts inventoried._')
    } else {
        $null = $sb.AppendLine('| Risk | Account | Subscription | HTTPS | Min TLS | Blob Public | Firewall | Summary |')
        $null = $sb.AppendLine('| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |')
        foreach ($sa in @($Model.StorageAccounts)) {
            $null = $sb.AppendLine(('| **{0}** | `{1}` | {2} | {3} | `{4}` | {5} | {6} | {7} |' -f `
                (ConvertTo-AuditMarkdownCell $sa.RiskLevel), (ConvertTo-AuditMarkdownCell $sa.StorageAccountName),
                (ConvertTo-AuditMarkdownCell $sa.SubscriptionName), $(if ($sa.HttpsOnly) { 'Yes' } else { 'NO' }),
                (ConvertTo-AuditMarkdownCell $sa.MinTls), $(if ($sa.BlobPublicAccess) { 'ENABLED' } else { 'Off' }),
                (ConvertTo-AuditMarkdownCell $sa.NetworkDefaultAction), (ConvertTo-AuditMarkdownCell $sa.FindingsSummary)))
        }
    }
    $null = $sb.AppendLine('')

    $null = $sb.AppendLine('---')
    $null = $sb.AppendLine('')
    $null = $sb.AppendLine('**Read-Only Security Posture:** Generated without modifying any Azure resource.  ')
    $null = $sb.AppendLine(('**Cost Estimate Disclaimer:** Unused resource monthly savings estimates are shown in **{0}** using approximate FX conversion (rate {1}; source: {2}); consult Azure Cost Management for exact billing.' -f $curCode, $curRate, (ConvertTo-AuditMarkdownCell $priceSrc)))

    return $sb.ToString()
}

function New-AzureAuditHtmlReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Model,
        [hashtable]$CurrencyInfo = $null
    )
    if ($null -eq $CurrencyInfo) { $CurrencyInfo = Resolve-AuditCurrencyInfo }
    $curCode = [string]$CurrencyInfo.Code
    $curSym  = [string]$CurrencyInfo.Symbol
    $curRate = [double]$CurrencyInfo.Rate
    $fmtMoney = { param([double]$Usd) Format-AuditMoney -Amount (Convert-AuditCurrencyFromUsd -UsdAmount $Usd -Rate $curRate -CurrencyCode $curCode) -Symbol $curSym -CurrencyCode $curCode }

    $p = $Model.Posture
    $supCount = if ($p.PSObject.Properties['Suppressed']) { [int]$p.Suppressed } else { 0 }
    $isMasked = [bool]($Model.PSObject.Properties['IsMasked'] -and $Model.IsMasked)
    $priceSrc = if ($Model.PSObject.Properties['PricingSource']) { [string]$Model.PricingSource } else { 'Heuristic USD' }
    $demoBanner = if ($Model.IsDemo) {
        '<div class="banner-demo">DEMO DATA &mdash; SYNTHETIC MULTI-SUBSCRIPTION AZURE ESTATE FOR OFFLINE EVALUATION</div>'
    } else { '' }
    if ($isMasked) {
        $demoBanner += '<div class="banner-demo" style="background:#1e3a5f;">PII MASKED &mdash; SALTED SHA-256 PSEUDONYMS APPLIED FOR SAFE SHARING</div>'
    }

    $scoreColor = if ($p.Score -ge 85) { '#0e7a0d' } elseif ($p.Score -ge 70) { '#9a6700' } elseif ($p.Score -ge 55) { '#ca5010' } else { '#c50f1f' }

    # Severity bars
    $sevMax = [Math]::Max(1, (@($p.Critical, $p.High, $p.Medium, $p.Low, $p.Info) | Measure-Object -Maximum).Maximum)
    $sevRows = @(
        @{ Label = 'Critical'; Count = $p.Critical; Color = '#c50f1f' }
        @{ Label = 'High';     Count = $p.High;     Color = '#ca5010' }
        @{ Label = 'Medium';   Count = $p.Medium;   Color = '#b47b00' }
        @{ Label = 'Low';      Count = $p.Low;      Color = '#0078d4' }
        @{ Label = 'Info';     Count = $p.Info;     Color = '#64748b' }
    )
    $sevHtml = New-Object System.Text.StringBuilder
    foreach ($sr in $sevRows) {
        $pct = [int][Math]::Round(($sr.Count / $sevMax) * 100)
        $null = $sevHtml.AppendLine(('<div class="bar-row"><span>{0}</span><div class="bar-track"><div class="bar-fill" style="width:{1}%;background:{2};"></div></div><span class="bar-val">{3}</span></div>' -f
            $sr.Label, $pct, $sr.Color, $sr.Count))
    }

    # Auditor bars
    $audNames = @('Unused Resource Detector', 'Azure VM Inventory', 'Azure RBAC Auditor', 'Public Exposure Auditor', 'Storage Security Auditor')
    $audCounts = @()
    foreach ($an in $audNames) {
        $c = @($Model.Findings | Where-Object { $_.Auditor -eq $an }).Count
        $audCounts += [PSCustomObject]@{ Name = $an; Count = $c }
    }
    $audMax = [Math]::Max(1, (($audCounts | Measure-Object -Property Count -Maximum).Maximum))
    $audHtml = New-Object System.Text.StringBuilder
    foreach ($ac in $audCounts) {
        $pct = [int][Math]::Round(($ac.Count / $audMax) * 100)
        $null = $audHtml.AppendLine(('<div class="bar-row"><span>{0}</span><div class="bar-track"><div class="bar-fill" style="width:{1}%;background:linear-gradient(90deg,#0078d4,#0e7a7d);"></div></div><span class="bar-val">{2}</span></div>' -f
            (ConvertTo-AuditHtmlSafe $ac.Name), $pct, $ac.Count))
    }

    # Subscription coverage rows
    $subHtml = New-Object System.Text.StringBuilder
    foreach ($s in @($Model.Subscriptions)) {
        $fCnt = @($Model.Findings | Where-Object { $_.SubscriptionId -eq $s.Id }).Count
        $cCnt = @($Model.Findings | Where-Object { $_.SubscriptionId -eq $s.Id -and $_.Severity -eq 'Critical' }).Count
        $null = $subHtml.AppendLine(('<tr><td>{0}</td><td><code>{1}</code></td><td>{2}</td><td class="num">{3}</td><td class="num strong">{4}</td></tr>' -f
            (ConvertTo-AuditHtmlSafe $s.Name), (ConvertTo-AuditHtmlSafe $s.Id), (ConvertTo-AuditHtmlSafe $s.Status), $fCnt, $cCnt))
    }

    # Top 50 findings
    $topHtml = New-Object System.Text.StringBuilder
    foreach ($f in @($Model.Findings | Select-Object -First 50)) {
        $cls = switch ($f.Severity) { 'Critical' { 'sev-crit' } 'High' { 'sev-high' } 'Medium' { 'sev-med' } 'Low' { 'sev-low' } default { 'sev-info' } }
        $null = $topHtml.AppendLine(('<tr><td><span class="badge {0}">{1}</span></td><td>{2}</td><td>{3}</td><td><strong>{4}</strong><div class="muted">{5}</div></td><td>{6}</td><td>{7}</td></tr>' -f
            $cls, (ConvertTo-AuditHtmlSafe $f.Severity), (ConvertTo-AuditHtmlSafe $f.Auditor),
            (ConvertTo-AuditHtmlSafe $f.SubscriptionName), (ConvertTo-AuditHtmlSafe $f.ResourceName),
            (ConvertTo-AuditHtmlSafe $f.ResourceGroup), (ConvertTo-AuditHtmlSafe $f.Issue),
            (ConvertTo-AuditHtmlSafe $f.Recommendation)))
    }

    # Unused resources table (top 30)
    $unusedHtml = New-Object System.Text.StringBuilder
    foreach ($u in @($Model.UnusedResources | Select-Object -First 30)) {
        $null = $unusedHtml.AppendLine(('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td><td class="num">{5}</td></tr>' -f
            (ConvertTo-AuditHtmlSafe $u.ResourceType), (ConvertTo-AuditHtmlSafe $u.ResourceName),
            (ConvertTo-AuditHtmlSafe $u.SubscriptionName), (ConvertTo-AuditHtmlSafe $u.ResourceGroup),
            (ConvertTo-AuditHtmlSafe $u.Details), (ConvertTo-AuditHtmlSafe (& $fmtMoney ([double]$u.EstMonthlyCost)))))
    }

    # Risky NSG rules (top 30)
    $nsgHtml = New-Object System.Text.StringBuilder
    foreach ($nr in @($Model.RiskyNsgRules | Select-Object -First 30)) {
        $cls = switch ($nr.Severity) { 'Critical' { 'sev-crit' } 'High' { 'sev-high' } 'Medium' { 'sev-med' } 'Low' { 'sev-low' } default { 'sev-info' } }
        $null = $nsgHtml.AppendLine(('<tr><td><span class="badge {0}">{1}</span></td><td>{2}</td><td>{3}</td><td><code>{4}</code></td><td>{5}</td><td>{6}</td></tr>' -f
            $cls, (ConvertTo-AuditHtmlSafe $nr.Severity), (ConvertTo-AuditHtmlSafe $nr.NsgName),
            (ConvertTo-AuditHtmlSafe $nr.RuleName), (ConvertTo-AuditHtmlSafe $nr.DestinationPorts),
            (ConvertTo-AuditHtmlSafe $nr.ExposedServices), (ConvertTo-AuditHtmlSafe $nr.ExposureState)))
    }

    # Storage accounts table
    $saHtml = New-Object System.Text.StringBuilder
    foreach ($sa in @($Model.StorageAccounts)) {
        $cls = switch ($sa.RiskLevel) { 'Critical' { 'sev-crit' } 'High' { 'sev-high' } 'Medium' { 'sev-med' } 'Low' { 'sev-low' } default { 'sev-info' } }
        $null = $saHtml.AppendLine(('<tr><td><span class="badge {0}">{1}</span></td><td><strong>{2}</strong></td><td>{3}</td><td>{4}</td><td>{5}</td><td>{6}</td><td>{7}</td><td>{8}</td></tr>' -f
            $cls, (ConvertTo-AuditHtmlSafe $sa.RiskLevel), (ConvertTo-AuditHtmlSafe $sa.StorageAccountName),
            (ConvertTo-AuditHtmlSafe $sa.SubscriptionName), $(if ($sa.HttpsOnly) { 'Yes' } else { 'NO' }),
            (ConvertTo-AuditHtmlSafe $sa.MinTls), $(if ($sa.BlobPublicAccess) { 'ENABLED' } else { 'Off' }),
            (ConvertTo-AuditHtmlSafe $sa.NetworkDefaultAction), (ConvertTo-AuditHtmlSafe $sa.FindingsSummary)))
    }

    $vmCount = @($Model.VmInventory).Count
    $vmRunning = @($Model.VmInventory | Where-Object { $_.PowerState -eq 'running' }).Count
    $vmDealloc = @($Model.VmInventory | Where-Object { $_.PowerState -eq 'deallocated' }).Count
    $privRbac  = @($Model.RbacAssignments | Where-Object { $_.RiskLevel -in @('Critical', 'High') }).Count
    $saRisk    = @($Model.StorageAccounts | Where-Object { $_.RiskLevel -in @('Critical', 'High') }).Count

    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Azure Infrastructure Audit Executive Report</title>
<style>
  :root { --navy:#0b1f3a; --blue:#0078d4; --teal:#0e7a7d; --bg:#f4f6f9; --card:#fff; --line:#e1e6ec; --text:#1e293b; --muted:#64748b; --crit:#c50f1f; --high:#ca5010; --med:#b47b00; --low:#0078d4; --ok:#0e7a0d; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:'Segoe UI',system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); line-height:1.45; }
  .banner-demo { background:#7a2e0e; color:#fff; text-align:center; padding:8px 16px; font-weight:700; letter-spacing:0.6px; font-size:12px; }
  header { background:linear-gradient(120deg,var(--navy),#113763); color:#fff; padding:26px 36px; }
  header h1 { margin:0 0 6px; font-size:24px; font-weight:600; }
  header .sub { color:#cbd5e1; font-size:13px; }
  main { max-width:1300px; margin:22px auto; padding:0 24px 40px; }
  .kpis { display:grid; grid-template-columns:repeat(auto-fit,minmax(185px,1fr)); gap:14px; margin-bottom:20px; }
  .kpi { background:var(--card); border:1px solid var(--line); border-radius:8px; padding:15px 17px; border-top:4px solid var(--blue); }
  .kpi.crit { border-top-color:var(--crit); }
  .kpi.warn { border-top-color:var(--high); }
  .kpi .lbl { font-size:11px; text-transform:uppercase; letter-spacing:0.6px; color:var(--muted); font-weight:600; }
  .kpi .val { font-size:26px; font-weight:700; margin-top:4px; color:var(--navy); }
  .kpi .note { font-size:12px; color:var(--muted); margin-top:2px; }
  .card { background:var(--card); border:1px solid var(--line); border-radius:8px; padding:20px 22px; margin-bottom:18px; }
  .card h2 { margin:0 0 12px; font-size:16px; color:var(--navy); border-bottom:1px solid var(--line); padding-bottom:8px; }
  .two-col { display:grid; grid-template-columns:1fr 1fr; gap:18px; }
  @media (max-width:900px) { .two-col { grid-template-columns:1fr; } }
  .bar-row { display:grid; grid-template-columns:190px 1fr 48px; align-items:center; gap:12px; margin-bottom:9px; font-size:13px; }
  .bar-track { background:#e8edf3; height:14px; border-radius:7px; overflow:hidden; }
  .bar-fill { height:100%; border-radius:7px; }
  .bar-val { text-align:right; font-weight:700; }
  table { width:100%; border-collapse:collapse; font-size:12px; }
  th { text-align:left; background:#f8fafc; color:#334155; font-weight:600; padding:8px 9px; border-bottom:2px solid var(--line); }
  td { padding:7px 9px; border-bottom:1px solid var(--line); vertical-align:top; }
  tr:hover td { background:#f8fbff; }
  .num { text-align:right; white-space:nowrap; }
  .strong { font-weight:700; }
  .muted { color:var(--muted); font-size:11px; }
  code { background:#f1f5f9; padding:1px 5px; border-radius:4px; font-size:11.5px; }
  .badge { display:inline-block; padding:2px 7px; border-radius:4px; font-size:11px; font-weight:600; color:#fff; }
  .sev-crit { background:var(--crit); }
  .sev-high { background:var(--high); }
  .sev-med  { background:var(--med); }
  .sev-low  { background:var(--low); }
  .sev-info { background:#64748b; }
  footer { font-size:11.5px; color:var(--muted); text-align:center; padding:12px 20px 28px; }
  @media print { body { background:#fff; } .card { break-inside:avoid; border-color:#ccc; } }
</style>
</head>
<body>
$demoBanner
<header>
  <h1>Azure Infrastructure Audit &amp; Security Posture Report</h1>
  <div class="sub">Tenant: <strong>$(ConvertTo-AuditHtmlSafe $Model.TenantId)</strong> &nbsp;|&nbsp; Subscriptions: $(@($Model.Subscriptions).Count) &nbsp;|&nbsp; Currency: $(ConvertTo-AuditHtmlSafe $curCode) &nbsp;|&nbsp; Generated: $(ConvertTo-AuditHtmlSafe $Model.GeneratedLocal) &nbsp;|&nbsp; Tool v$(ConvertTo-AuditHtmlSafe $Model.ToolVersion) &nbsp;|&nbsp; Read-Only Audit</div>
</header>
<main>
  <section class="kpis">
    <div class="kpi" style="border-top-color:$scoreColor;"><div class="lbl">Posture Score</div><div class="val" style="color:$scoreColor;">$($p.Score) / 100 ($($p.Grade))</div><div class="note">Heuristic score$(if ($supCount -gt 0) { " &bull; $supCount suppressed" })</div></div>
    <div class="kpi crit"><div class="lbl">Active Findings</div><div class="val">$($p.Total)</div><div class="note">$($p.Critical) Critical &bull; $($p.High) High</div></div>
    <div class="kpi warn"><div class="lbl">Unused Resources</div><div class="val">$(@($Model.UnusedResources).Count)</div><div class="note">Est. $(ConvertTo-AuditHtmlSafe (& $fmtMoney ([double]$Model.TotalMonthlyWaste)))/mo waste</div></div>
    <div class="kpi"><div class="lbl">Virtual Machines</div><div class="val">$vmCount</div><div class="note">$vmRunning running &bull; $vmDealloc deallocated</div></div>
    <div class="kpi warn"><div class="lbl">Privileged RBAC</div><div class="val">$privRbac</div><div class="note">$(@($Model.RbacAssignments).Count) total assignments</div></div>
    <div class="kpi crit"><div class="lbl">Exposure &amp; Storage</div><div class="val">$(@($Model.RiskyNsgRules).Count) / $saRisk</div><div class="note">Risky NSG rules / High-risk storage</div></div>
  </section>

  <div class="two-col">
    <section class="card">
      <h2>Findings by Severity</h2>
      $($sevHtml.ToString())
    </section>
    <section class="card">
      <h2>Findings by Auditor Module</h2>
      $($audHtml.ToString())
    </section>
  </div>

  <section class="card">
    <h2>Subscription Coverage</h2>
    <table>
      <thead><tr><th>Subscription Name</th><th>Subscription ID</th><th>Status</th><th class="num">Findings</th><th class="num">Critical</th></tr></thead>
      <tbody>$($subHtml.ToString())</tbody>
    </table>
  </section>

  <section class="card">
    <h2>Prioritized Findings (Top 50)</h2>
    <table>
      <thead><tr><th>Severity</th><th>Auditor</th><th>Subscription</th><th>Resource</th><th>Issue</th><th>Recommendation</th></tr></thead>
      <tbody>$($topHtml.ToString())</tbody>
    </table>
  </section>

  <section class="card">
    <h2>Unused Resource Candidates (Top 30)</h2>
    <table>
      <thead><tr><th>Type</th><th>Resource Name</th><th>Subscription</th><th>Resource Group</th><th>Details</th><th class="num">Est. / Mo</th></tr></thead>
      <tbody>$($unusedHtml.ToString())</tbody>
    </table>
  </section>

  <section class="card">
    <h2>Risky Inbound NSG Rules (Top 30)</h2>
    <table>
      <thead><tr><th>Severity</th><th>NSG Name</th><th>Rule</th><th>Dst Ports</th><th>Exposed Services</th><th>Effective Exposure</th></tr></thead>
      <tbody>$($nsgHtml.ToString())</tbody>
    </table>
  </section>

  <section class="card">
    <h2>Storage Account Security Matrix</h2>
    <table>
      <thead><tr><th>Risk</th><th>Account</th><th>Subscription</th><th>HTTPS</th><th>Min TLS</th><th>Blob Public</th><th>Firewall</th><th>Summary</th></tr></thead>
      <tbody>$($saHtml.ToString())</tbody>
    </table>
  </section>
</main>
<footer>
  <strong>Read-Only Security Posture:</strong> Generated without modifying any Azure resource. &nbsp;|&nbsp;
  <strong>Cost Estimate Disclaimer:</strong> Unused resource monthly savings estimates are shown in <strong>$(ConvertTo-AuditHtmlSafe $curCode)</strong> (FX rate $curRate; source: $(ConvertTo-AuditHtmlSafe $priceSrc)); consult Azure Cost Management for exact billing. &nbsp;|&nbsp;
  Operator: $(ConvertTo-AuditHtmlSafe $Model.Operator) &nbsp;|&nbsp;
  <a href="$(ConvertTo-AuditHtmlSafe $script:RepoUrl)" style="color:#0078d4;text-decoration:none;">GitHub</a>
</footer>
</body>
</html>
"@
    return $html
}

function New-AzureAuditRemediationScript {
    <#
        Generates a REVIEW-ONLY remediation PowerShell script.
        Implements SupportsShouldProcess, defaults strictly to DRY-RUN,
        and leaves destructive actions commented out for explicit CAB approval.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Model,
        [hashtable]$CurrencyInfo = $null
    )
    if ($null -eq $CurrencyInfo) { $CurrencyInfo = Resolve-AuditCurrencyInfo }
    $curCode = [string]$CurrencyInfo.Code
    $curSym  = [string]$CurrencyInfo.Symbol
    $curRate = [double]$CurrencyInfo.Rate
    $fmtMoney = { param([double]$Usd) Format-AuditMoney -Amount (Convert-AuditCurrencyFromUsd -UsdAmount $Usd -Rate $curRate -CurrencyCode $curCode) -Symbol $curSym -CurrencyCode $curCode }

    $sb = New-Object System.Text.StringBuilder
    $null = $sb.AppendLine('#Requires -Version 5.1')
    $null = $sb.AppendLine('<#')
    $null = $sb.AppendLine('.SYNOPSIS')
    $null = $sb.AppendLine('    REVIEW-ONLY Azure Infrastructure Remediation Plan (DRY-RUN DEFAULT).')
    $null = $sb.AppendLine('.DESCRIPTION')
    $null = $sb.AppendLine(('    Generated by Azure Infrastructure Auditor v{0} on {1}.' -f $Model.ToolVersion, $Model.GeneratedLocal))
    if ($Model.IsDemo) {
        $null = $sb.AppendLine('    *** DEMO DATA — SYNTHETIC RESOURCE NAMES ONLY. DO NOT RUN AGAINST PRODUCTION. ***')
    }
    $null = $sb.AppendLine('    DRY-RUN ONLY by default. Review every action with resource owners and CAB before')
    $null = $sb.AppendLine('    running with -ApplyChanges (and optionally -WhatIf first).')
    $null = $sb.AppendLine('#>')
    $null = $sb.AppendLine('[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = "High")]')
    $null = $sb.AppendLine('param(')
    $null = $sb.AppendLine('    [switch]$ApplyChanges')
    $null = $sb.AppendLine(')')
    $null = $sb.AppendLine('')
    $null = $sb.AppendLine('if (-not $ApplyChanges) {')
    $null = $sb.AppendLine('    Write-Host "DRY-RUN ONLY: No changes will be executed. Re-run with -ApplyChanges -WhatIf after reviewing." -ForegroundColor Yellow')
    $null = $sb.AppendLine('}')
    $null = $sb.AppendLine('')

    # Storage hardening commands
    $saFixes = @($Model.StorageAccounts | Where-Object { (-not $_.HttpsOnly) -or ($_.MinTls -notin @('TLS1_2', 'TLS1_3')) -or $_.BlobPublicAccess })
    $null = $sb.AppendLine('# --- 1. STORAGE ACCOUNT SECURITY HARDENING ---')
    if ($saFixes.Count -eq 0) {
        $null = $sb.AppendLine('# No automated storage hardening candidates detected.')
    } else {
        foreach ($sa in $saFixes) {
            $safeSub = ($sa.SubscriptionId -replace "'", "''")
            $safeRg  = ($sa.ResourceGroup -replace "'", "''")
            $safeName = ($sa.StorageAccountName -replace "'", "''")
            $null = $sb.AppendLine(('# Storage Account: {0} (Sub: {1}, Risk: {2})' -f $sa.StorageAccountName, $sa.SubscriptionName, $sa.RiskLevel))
            $null = $sb.AppendLine(('if ($ApplyChanges -and $PSCmdlet.ShouldProcess("{0}/{1}", "Enforce HTTPS, TLS 1.2, Disable Blob Public Access")) {{' -f $safeRg, $safeName))
            $null = $sb.AppendLine(('    Set-AzContext -SubscriptionId ''{0}'' -Scope Process | Out-Null' -f $safeSub))
            $null = $sb.AppendLine(('    Set-AzStorageAccount -ResourceGroupName ''{0}'' -Name ''{1}'' -EnableHttpsTrafficOnly $true -MinimumTlsVersion TLS1_2 -AllowBlobPublicAccess $false' -f $safeRg, $safeName))
            $null = $sb.AppendLine('}')
        }
    }
    $null = $sb.AppendLine('')

    # Unattached disks (commented out for safety)
    $disks = @($Model.UnusedResources | Where-Object { $_.ResourceType -eq 'Managed Disk' })
    $null = $sb.AppendLine('# --- 2. UNATTACHED MANAGED DISKS (MANUAL REVIEW & SNAPSHOT FIRST) ---')
    foreach ($d in $disks) {
        $safeRg = ($d.ResourceGroup -replace "'", "''")
        $safeName = ($d.ResourceName -replace "'", "''")
        $null = $sb.AppendLine(('# Disk: {0} | Est {1}/mo ({2}) | {3}' -f $d.ResourceName, (& $fmtMoney ([double]$d.EstMonthlyCost)), $curCode, $d.Details))
        $null = $sb.AppendLine(('# Remove-AzDisk -ResourceGroupName ''{0}'' -DiskName ''{1}'' -Force   # Uncomment ONLY after owner sign-off & snapshot' -f $safeRg, $safeName))
    }
    $null = $sb.AppendLine('')

    # Unassociated PIPs (commented out)
    $pips = @($Model.UnusedResources | Where-Object { $_.ResourceType -eq 'Public IP' })
    $null = $sb.AppendLine('# --- 3. UNASSOCIATED PUBLIC IPS (CHECK DNS FIRST) ---')
    foreach ($p in $pips) {
        $safeRg = ($p.ResourceGroup -replace "'", "''")
        $safeName = ($p.ResourceName -replace "'", "''")
        $null = $sb.AppendLine(('# PIP: {0} | Est {1}/mo ({2}) | {3}' -f $p.ResourceName, (& $fmtMoney ([double]$p.EstMonthlyCost)), $curCode, $p.Details))
        $null = $sb.AppendLine(('# Remove-AzPublicIpAddress -ResourceGroupName ''{0}'' -Name ''{1}'' -Force   # Uncomment ONLY after DNS review' -f $safeRg, $safeName))
    }
    $null = $sb.AppendLine('')

    # Risky NSG rules (review guidance only)
    $nsgs = @($Model.RiskyNsgRules | Where-Object { $_.Severity -in @('Critical', 'High') })
    $null = $sb.AppendLine('# --- 4. RISKY INBOUND NSG RULES (MANUAL REVIEW RECOMMENDED) ---')
    foreach ($nr in $nsgs) {
        $null = $sb.AppendLine(('# [{0}] NSG: {1} | Rule: {2} | Ports: {3} | Src: {4} | {5}' -f $nr.Severity, $nr.NsgName, $nr.RuleName, $nr.DestinationPorts, $nr.Source, $nr.ExposureState))
        $null = $sb.AppendLine(('#   -> Narrow SourceAddressPrefix or replace with Azure Bastion / JIT VM Access (CIS: {0}).' -f $nr.CisRef))
    }
    return $sb.ToString()
}

function Export-AzureAuditCsvBundle {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Model,
        [Parameter(Mandatory)][string]$OutputFolder,
        [hashtable]$CurrencyInfo = $null
    )
    if ($null -eq $CurrencyInfo) { $CurrencyInfo = Resolve-AuditCurrencyInfo }
    $curCode = [string]$CurrencyInfo.Code
    $curRate = [double]$CurrencyInfo.Rate

    $stamp = (Get-Date).ToString('yyyyMMdd_HHmmss')
    $bundleDir = Join-Path $OutputFolder ('Azure-InfraAudit_CSV_{0}' -f $stamp)
    New-Item -Path $bundleDir -ItemType Directory -Force -ErrorAction Stop | Out-Null

    $findingsOut = @($Model.Findings | ForEach-Object {
        $f = $_
        [PSCustomObject]@{
            FindingId = $f.FindingId; Severity = $f.Severity; Suppressed = [bool]$f.Suppressed; SuppressionReason = $f.SuppressionReason
            Auditor = $f.Auditor; Category = $f.Category; SubscriptionName = $f.SubscriptionName; SubscriptionId = $f.SubscriptionId
            ResourceGroup = $f.ResourceGroup; ResourceName = $f.ResourceName; ResourceType = $f.ResourceType
            Issue = $f.Issue; Details = $f.Details; Recommendation = $f.Recommendation; CisRef = $f.CisRef
            Currency = $curCode; EstMonthlyCost = (Convert-AuditCurrencyFromUsd -UsdAmount ([double]$f.EstMonthlyCost) -Rate $curRate -CurrencyCode $curCode)
            ResourceId = $f.ResourceId
        }
    })
    $unusedOut = @($Model.UnusedResources | ForEach-Object {
        $u = $_
        [PSCustomObject]@{
            SubscriptionName = $u.SubscriptionName; SubscriptionId = $u.SubscriptionId; ResourceGroup = $u.ResourceGroup
            ResourceName = $u.ResourceName; ResourceType = $u.ResourceType; Location = $u.Location; Details = $u.Details
            AgeDays = $u.AgeDays; Currency = $curCode
            EstMonthlyCost = (Convert-AuditCurrencyFromUsd -UsdAmount ([double]$u.EstMonthlyCost) -Rate $curRate -CurrencyCode $curCode)
            Severity = $u.Severity; Recommendation = $u.Recommendation; ResourceId = $u.ResourceId
        }
    })

    Export-AuditSafeCsv -Data $findingsOut -Path (Join-Path $bundleDir 'AllFindings.csv') `
        -Columns @('FindingId','Severity','Suppressed','SuppressionReason','Auditor','Category','SubscriptionName','SubscriptionId','ResourceGroup','ResourceName','ResourceType','Issue','Details','Recommendation','CisRef','Currency','EstMonthlyCost','ResourceId')
    Export-AuditSafeCsv -Data $unusedOut -Path (Join-Path $bundleDir 'UnusedResources.csv') `
        -Columns @('SubscriptionName','SubscriptionId','ResourceGroup','ResourceName','ResourceType','Location','Details','AgeDays','Currency','EstMonthlyCost','Severity','Recommendation','ResourceId')
    Export-AuditSafeCsv -Data @($Model.VmInventory) -Path (Join-Path $bundleDir 'VMInventory.csv') `
        -Columns @('SubscriptionName','SubscriptionId','ResourceGroup','VmName','Location','VmSize','vCpus','MemoryGB','OsType','OsOffer','PowerState','Zone','AvailabilitySet','OsDiskName','OsDiskSizeGB','OsDiskSku','DataDiskCount','DataDiskTotalGB','IsUnmanagedDisk','DiskEncryptedHostOrAde','PrivateIps','PublicIps','VNet','Subnet','NsgName','ManagedIdentity','BootDiagnosticsEnabled','Tags','ResourceId')
    Export-AuditSafeCsv -Data @($Model.RbacAssignments) -Path (Join-Path $bundleDir 'RBACAssignments.csv') `
        -Columns @('SubscriptionName','SubscriptionId','PrincipalName','SignInName','ObjectType','ObjectId','RoleName','IsCustomRole','RiskLevel','ScopeLevel','Scope','IsExternal','IsOrphaned','IsClassicAdmin','Flags','AssignmentId')
    Export-AuditSafeCsv -Data @($Model.PublicIps) -Path (Join-Path $bundleDir 'PublicIPs.csv') `
        -Columns @('SubscriptionName','SubscriptionId','ResourceGroup','Name','Location','SkuName','AllocationMethod','IpAddress','IpVersion','Fqdn','AssociatedTo','Status','ResourceId')
    Export-AuditSafeCsv -Data @($Model.RiskyNsgRules) -Path (Join-Path $bundleDir 'RiskyNSGRules.csv') `
        -Columns @('SubscriptionName','SubscriptionId','ResourceGroup','NsgName','RuleName','Priority','Protocol','Source','DestinationPorts','ExposedServices','ExposureState','AttachedTo','Severity','CisRef','NsgId')
    Export-AuditSafeCsv -Data @($Model.StorageAccounts) -Path (Join-Path $bundleDir 'StorageSecurity.csv') `
        -Columns @('SubscriptionName','SubscriptionId','ResourceGroup','StorageAccountName','Location','Kind','Sku','RiskLevel','HttpsOnly','MinTls','BlobPublicAccess','PublicContainers','PublicNetworkAccess','NetworkDefaultAction','PrivateEndpoints','SharedKeyAllowed','DefaultOAuth','CrossTenantRep','KeySource','InfraEncryption','SoftDelete','Versioning','FindingsSummary','ResourceId')

    return $bundleDir
}

function Export-AzureAuditAllBundle {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Model,
        [Parameter(Mandatory)][string]$OutputFolder,
        [hashtable]$CurrencyInfo = $null
    )
    if ($null -eq $CurrencyInfo) { $CurrencyInfo = Resolve-AuditCurrencyInfo }
    $stamp = (Get-Date).ToString('yyyyMMdd_HHmmss')
    $allDir = Join-Path $OutputFolder ('Azure-InfraAudit_ALL_{0}' -f $stamp)
    New-Item -Path $allDir -ItemType Directory -Force -ErrorAction Stop | Out-Null

    $htmlPath = Join-Path $allDir ('Azure-InfraAudit_{0}.html' -f $stamp)
    [System.IO.File]::WriteAllText($htmlPath, (New-AzureAuditHtmlReport -Model $Model -CurrencyInfo $CurrencyInfo), (New-Object System.Text.UTF8Encoding($false)))

    $mdPath = Join-Path $allDir ('Azure-InfraAudit_{0}.md' -f $stamp)
    [System.IO.File]::WriteAllText($mdPath, (New-AzureAuditMarkdownReport -Model $Model -CurrencyInfo $CurrencyInfo), (New-Object System.Text.UTF8Encoding($false)))

    $jsonPath = Join-Path $allDir ('Azure-InfraAudit_{0}.json' -f $stamp)
    [System.IO.File]::WriteAllText($jsonPath, ($Model | ConvertTo-Json -Depth 8), (New-Object System.Text.UTF8Encoding($false)))

    $remPath = Join-Path $allDir ('Azure-InfraAudit_RemediationPlan_{0}.ps1' -f $stamp)
    [System.IO.File]::WriteAllText($remPath, (New-AzureAuditRemediationScript -Model $Model -CurrencyInfo $CurrencyInfo), (New-Object System.Text.UTF8Encoding($false)))

    $null = Export-AzureAuditCsvBundle -Model $Model -OutputFolder $allDir -CurrencyInfo $CurrencyInfo
    return $allDir
}

function Export-AzureAuditExcelWorkbook {
    <#
        Exports a styled multi-tab Excel (.xlsx) workbook using the optional ImportExcel module.
        Verifies EPPlus.dll is present before loading and throws an actionable message if missing or blocked.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Model,
        [Parameter(Mandatory)][string]$Path,
        [hashtable]$CurrencyInfo = $null
    )
    $ieMod = Get-Module -ListAvailable -Name 'ImportExcel' | Sort-Object Version -Descending | Select-Object -First 1
    if (-not $ieMod) {
        throw 'The optional ImportExcel module is not installed. Install with: Install-Module ImportExcel -Scope CurrentUser'
    }

    $epplusPath = Join-Path $ieMod.ModuleBase 'EPPlus.dll'
    if (-not (Test-Path -LiteralPath $epplusPath -ErrorAction SilentlyContinue)) {
        throw ("ImportExcel {0} is installed, but EPPlus.dll is missing at '{1}'. Reinstall with: Uninstall-Module ImportExcel -AllVersions -Force; Install-Module ImportExcel -Scope CurrentUser -Force -AllowClobber" -f $ieMod.Version, $epplusPath)
    }

    try {
        Import-Module -Name $ieMod.Path -Force -ErrorAction Stop
    } catch {
        $errText = Get-AuditErrorText $_
        throw ("Failed to load ImportExcel {0} ({1}). Try running Unblock-File on '{2}' or reinstalling with: Uninstall-Module ImportExcel -AllVersions -Force; Install-Module ImportExcel -Scope CurrentUser -Force -AllowClobber" -f $ieMod.Version, $errText, $epplusPath)
    }

    if ($null -eq $CurrencyInfo) { $CurrencyInfo = Resolve-AuditCurrencyInfo }
    $curCode = [string]$CurrencyInfo.Code
    $curRate = [double]$CurrencyInfo.Rate

    if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Force -ErrorAction Stop }

    $summaryRows = @(
        [PSCustomObject]@{ Metric = 'Posture Score';       Value = ('{0} / 100 ({1})' -f $Model.Posture.Score, $Model.Posture.Grade) }
        [PSCustomObject]@{ Metric = 'Active Findings';     Value = $Model.Posture.Total }
        [PSCustomObject]@{ Metric = 'Critical / High';     Value = ('{0} / {1}' -f $Model.Posture.Critical, $Model.Posture.High) }
        [PSCustomObject]@{ Metric = 'Suppressed Findings'; Value = $(if ($Model.Posture.PSObject.Properties['Suppressed']) { [int]$Model.Posture.Suppressed } else { 0 }) }
        [PSCustomObject]@{ Metric = 'Unused Resources';    Value = @($Model.UnusedResources).Count }
        [PSCustomObject]@{ Metric = ('Est Monthly Waste ({0})' -f $curCode); Value = (Convert-AuditCurrencyFromUsd -UsdAmount ([double]$Model.TotalMonthlyWaste) -Rate $curRate -CurrencyCode $curCode) }
        [PSCustomObject]@{ Metric = 'Pricing Source';      Value = $(if ($Model.PSObject.Properties['PricingSource']) { [string]$Model.PricingSource } else { 'Heuristic USD' }) }
        [PSCustomObject]@{ Metric = 'PII Masked';          Value = [bool]($Model.PSObject.Properties['IsMasked'] -and $Model.IsMasked) }
        [PSCustomObject]@{ Metric = 'Demo Data';           Value = [bool]$Model.IsDemo }
        [PSCustomObject]@{ Metric = 'Generated';           Value = [string]$Model.GeneratedLocal }
    )
    $summaryRows | Export-Excel -Path $Path -WorksheetName 'Summary' -AutoSize -FreezeTopRow -BoldTopRow -TableStyle Medium9

    $findingsOut = @($Model.Findings | ForEach-Object {
        $f = $_
        [PSCustomObject]@{
            FindingId = $f.FindingId; Severity = $f.Severity; Suppressed = [bool]$f.Suppressed
            Auditor = $f.Auditor; Category = $f.Category; Subscription = $f.SubscriptionName
            ResourceGroup = $f.ResourceGroup; ResourceName = $f.ResourceName; Issue = $f.Issue
            Recommendation = $f.Recommendation; CisRef = $f.CisRef; Currency = $curCode
            EstMonthlyCost = (Convert-AuditCurrencyFromUsd -UsdAmount ([double]$f.EstMonthlyCost) -Rate $curRate -CurrencyCode $curCode)
        }
    })
    if ($findingsOut.Count -gt 0) {
        $findingsOut | Export-Excel -Path $Path -WorksheetName 'Findings' -AutoSize -AutoFilter -FreezeTopRow -BoldTopRow -TableStyle Medium2
    }
    $unusedOut = @($Model.UnusedResources | ForEach-Object {
        $u = $_
        [PSCustomObject]@{
            Severity = $u.Severity; Type = $u.ResourceType; ResourceName = $u.ResourceName
            Subscription = $u.SubscriptionName; ResourceGroup = $u.ResourceGroup; Location = $u.Location
            Details = $u.Details; AgeDays = $u.AgeDays; Currency = $curCode
            EstMonthlyCost = (Convert-AuditCurrencyFromUsd -UsdAmount ([double]$u.EstMonthlyCost) -Rate $curRate -CurrencyCode $curCode)
            Recommendation = $u.Recommendation
        }
    })
    if ($unusedOut.Count -gt 0) {
        $unusedOut | Export-Excel -Path $Path -WorksheetName 'UnusedResources' -AutoSize -AutoFilter -FreezeTopRow -BoldTopRow -TableStyle Medium3
    }
    if (@($Model.VmInventory).Count -gt 0) {
        @($Model.VmInventory) | Export-Excel -Path $Path -WorksheetName 'VMInventory' -AutoSize -AutoFilter -FreezeTopRow -BoldTopRow -TableStyle Medium6
    }
    if (@($Model.RbacAssignments).Count -gt 0) {
        @($Model.RbacAssignments) | Export-Excel -Path $Path -WorksheetName 'RBAC' -AutoSize -AutoFilter -FreezeTopRow -BoldTopRow -TableStyle Medium5
    }
    if (@($Model.PublicIps).Count -gt 0) {
        @($Model.PublicIps) | Export-Excel -Path $Path -WorksheetName 'PublicIPs' -AutoSize -AutoFilter -FreezeTopRow -BoldTopRow -TableStyle Medium4
    }
    if (@($Model.RiskyNsgRules).Count -gt 0) {
        @($Model.RiskyNsgRules) | Export-Excel -Path $Path -WorksheetName 'RiskyNSGRules' -AutoSize -AutoFilter -FreezeTopRow -BoldTopRow -TableStyle Medium10
    }
    if (@($Model.StorageAccounts).Count -gt 0) {
        @($Model.StorageAccounts) | Export-Excel -Path $Path -WorksheetName 'StorageSecurity' -AutoSize -AutoFilter -FreezeTopRow -BoldTopRow -TableStyle Medium7
    }
    return $Path
}

# ===================================================================================================
# WPF ASSEMBLIES & XAML USER INTERFACE
# ===================================================================================================
Add-Type -AssemblyName PresentationFramework
Add-Type -AssemblyName PresentationCore
Add-Type -AssemblyName WindowsBase
Add-Type -AssemblyName System.Windows.Forms

[string]$script:XamlString = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Azure Infrastructure Auditor v1.1.0 — Read-Only"
        Height="860" Width="1380" MinHeight="680" MinWidth="1120"
        WindowStartupLocation="CenterScreen"
        Background="#F4F6F9"
        FontFamily="Segoe UI">
    <Window.Resources>
        <SolidColorBrush x:Key="NavyBrush" Color="#0B1F3A"/>
        <SolidColorBrush x:Key="BlueBrush" Color="#0078D4"/>
        <SolidColorBrush x:Key="TealBrush" Color="#0E7A7D"/>
        <SolidColorBrush x:Key="BorderBrushLight" Color="#DDE3EC"/>
        <SolidColorBrush x:Key="TextDark" Color="#1E293B"/>
        <SolidColorBrush x:Key="TextMuted" Color="#64748B"/>
        <SolidColorBrush x:Key="CritBrush" Color="#C50F1F"/>
        <SolidColorBrush x:Key="HighBrush" Color="#CA5010"/>
        <SolidColorBrush x:Key="MedBrush" Color="#B47B00"/>
        <SolidColorBrush x:Key="OkBrush" Color="#0E7A0D"/>

        <Style x:Key="BtnPrimary" TargetType="Button">
            <Setter Property="Background" Value="#0078D4"/>
            <Setter Property="Foreground" Value="White"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="FontSize" Value="12"/>
            <Setter Property="Padding" Value="12,6"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="Bd" Background="{TemplateBinding Background}" CornerRadius="4" Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="Bd" Property="Background" Value="#106EBE"/>
                            </Trigger>
                            <Trigger Property="IsEnabled" Value="False">
                                <Setter TargetName="Bd" Property="Background" Value="#CBD5E1"/>
                                <Setter Property="Foreground" Value="#64748B"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <Style x:Key="BtnSecondary" TargetType="Button">
            <Setter Property="Background" Value="White"/>
            <Setter Property="Foreground" Value="#1E293B"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="FontSize" Value="11.5"/>
            <Setter Property="Padding" Value="10,5"/>
            <Setter Property="BorderBrush" Value="#CBD5E1"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="Bd" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                                BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="4" Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="Bd" Property="Background" Value="#F1F5F9"/>
                            </Trigger>
                            <Trigger Property="IsEnabled" Value="False">
                                <Setter TargetName="Bd" Property="Background" Value="#F8FAFC"/>
                                <Setter Property="Foreground" Value="#94A3B8"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <Style x:Key="BtnDanger" TargetType="Button" BasedOn="{StaticResource BtnPrimary}">
            <Setter Property="Background" Value="#C50F1F"/>
            <Style.Triggers>
                <Trigger Property="IsMouseOver" Value="True">
                    <Setter Property="Background" Value="#A50D1A"/>
                </Trigger>
            </Style.Triggers>
        </Style>

        <Style x:Key="KpiCard" TargetType="Border">
            <Setter Property="Background" Value="White"/>
            <Setter Property="BorderBrush" Value="#DDE3EC"/>
            <Setter Property="BorderThickness" Value="1,3,1,1"/>
            <Setter Property="CornerRadius" Value="6"/>
            <Setter Property="Padding" Value="12,9"/>
            <Setter Property="Margin" Value="0,0,10,0"/>
        </Style>

        <Style x:Key="CardBorder" TargetType="Border">
            <Setter Property="Background" Value="White"/>
            <Setter Property="BorderBrush" Value="#DDE3EC"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="CornerRadius" Value="6"/>
            <Setter Property="Padding" Value="12"/>
        </Style>

        <Style TargetType="DataGrid">
            <Setter Property="AutoGenerateColumns" Value="False"/>
            <Setter Property="IsReadOnly" Value="True"/>
            <Setter Property="CanUserAddRows" Value="False"/>
            <Setter Property="CanUserDeleteRows" Value="False"/>
            <Setter Property="GridLinesVisibility" Value="Horizontal"/>
            <Setter Property="HorizontalGridLinesBrush" Value="#EDF1F5"/>
            <Setter Property="RowHeaderWidth" Value="0"/>
            <Setter Property="AlternatingRowBackground" Value="#FAFBFD"/>
            <Setter Property="Background" Value="White"/>
            <Setter Property="BorderBrush" Value="#DDE3EC"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="FontSize" Value="11.5"/>
            <Setter Property="RowHeight" Value="26"/>
            <Setter Property="SelectionMode" Value="Single"/>
            <Setter Property="EnableRowVirtualization" Value="True"/>
        </Style>

        <Style TargetType="DataGridColumnHeader">
            <Setter Property="Background" Value="#F1F5F9"/>
            <Setter Property="Foreground" Value="#334155"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="FontSize" Value="11"/>
            <Setter Property="Padding" Value="8,6"/>
            <Setter Property="BorderBrush" Value="#DDE3EC"/>
            <Setter Property="BorderThickness" Value="0,0,1,1"/>
        </Style>

        <Style x:Key="SeverityCell" TargetType="DataGridCell">
            <Setter Property="FontWeight" Value="Bold"/>
            <Setter Property="Padding" Value="4,0"/>
            <Style.Triggers>
                <DataTrigger Binding="{Binding Severity}" Value="Critical"><Setter Property="Foreground" Value="#C50F1F"/></DataTrigger>
                <DataTrigger Binding="{Binding Severity}" Value="High"><Setter Property="Foreground" Value="#CA5010"/></DataTrigger>
                <DataTrigger Binding="{Binding Severity}" Value="Medium"><Setter Property="Foreground" Value="#9A6700"/></DataTrigger>
                <DataTrigger Binding="{Binding Severity}" Value="Low"><Setter Property="Foreground" Value="#0078D4"/></DataTrigger>
                <DataTrigger Binding="{Binding Severity}" Value="Info"><Setter Property="Foreground" Value="#64748B"/></DataTrigger>
            </Style.Triggers>
        </Style>

        <Style x:Key="RiskLevelCell" TargetType="DataGridCell">
            <Setter Property="FontWeight" Value="Bold"/>
            <Style.Triggers>
                <DataTrigger Binding="{Binding RiskLevel}" Value="Critical"><Setter Property="Foreground" Value="#C50F1F"/></DataTrigger>
                <DataTrigger Binding="{Binding RiskLevel}" Value="High"><Setter Property="Foreground" Value="#CA5010"/></DataTrigger>
                <DataTrigger Binding="{Binding RiskLevel}" Value="Medium"><Setter Property="Foreground" Value="#9A6700"/></DataTrigger>
                <DataTrigger Binding="{Binding RiskLevel}" Value="Low"><Setter Property="Foreground" Value="#0078D4"/></DataTrigger>
                <DataTrigger Binding="{Binding RiskLevel}" Value="Standard"><Setter Property="Foreground" Value="#64748B"/></DataTrigger>
                <DataTrigger Binding="{Binding RiskLevel}" Value="Info"><Setter Property="Foreground" Value="#0E7A0D"/></DataTrigger>
            </Style.Triggers>
        </Style>

        <Style x:Key="PowerStateCell" TargetType="DataGridCell">
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Style.Triggers>
                <DataTrigger Binding="{Binding PowerState}" Value="running"><Setter Property="Foreground" Value="#0E7A0D"/></DataTrigger>
                <DataTrigger Binding="{Binding PowerState}" Value="deallocated"><Setter Property="Foreground" Value="#64748B"/></DataTrigger>
                <DataTrigger Binding="{Binding PowerState}" Value="stopped"><Setter Property="Foreground" Value="#CA5010"/></DataTrigger>
            </Style.Triggers>
        </Style>
    </Window.Resources>

    <Grid>
        <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/> <!-- Demo Banner -->
            <RowDefinition Height="Auto"/> <!-- Header -->
            <RowDefinition Height="Auto"/> <!-- Connection Bar -->
            <RowDefinition Height="Auto"/> <!-- Auditors & Scope Bar -->
            <RowDefinition Height="Auto"/> <!-- Reports, Exceptions & Exports Bar -->
            <RowDefinition Height="Auto"/> <!-- KPI Strip -->
            <RowDefinition Height="*"/>    <!-- Main Tabs -->
            <RowDefinition Height="Auto"/> <!-- Footer Status -->
        </Grid.RowDefinitions>

        <!-- Row 0: Demo Watermark Banner -->
        <Border x:Name="BdrDemoBanner" Grid.Row="0" Background="#7A2E0E" Padding="8,4" Visibility="Collapsed">
            <TextBlock Text="DEMO DATA ACTIVE — SYNTHETIC MULTI-SUBSCRIPTION AZURE ESTATE LOADED FOR OFFLINE EVALUATION"
                       Foreground="White" FontWeight="Bold" FontSize="11.5" HorizontalAlignment="Center"/>
        </Border>

        <!-- Row 1: Brand Header -->
        <Border Grid.Row="1" Padding="18,11">
            <Border.Background>
                <LinearGradientBrush StartPoint="0,0" EndPoint="1,0">
                    <GradientStop Color="#0B1F3A" Offset="0"/>
                    <GradientStop Color="#113763" Offset="1"/>
                </LinearGradientBrush>
            </Border.Background>
            <DockPanel LastChildFill="True">
                <StackPanel DockPanel.Dock="Right" Orientation="Horizontal" VerticalAlignment="Center">
                    <Border Background="#0E7A0D" CornerRadius="10" Padding="10,3" Margin="0,0,8,0">
                        <TextBlock Text="READ-ONLY POSTURE" Foreground="White" FontSize="10" FontWeight="Bold"/>
                    </Border>
                    <Border Background="#1F4A78" CornerRadius="10" Padding="10,3">
                        <TextBlock x:Name="TxtVersionBadge" Text="v1.1.0" Foreground="#E2E8F0" FontSize="10" FontWeight="SemiBold"/>
                    </Border>
                </StackPanel>
                <StackPanel>
                    <TextBlock Text="Azure Infrastructure Auditor" Foreground="White" FontSize="19" FontWeight="SemiBold"/>
                    <TextBlock Text="Inventory Azure resources, detect unused spend, audit RBAC privileges, public exposures &amp; storage security."
                               Foreground="#CBD5E1" FontSize="11.5" Margin="0,1,0,0"/>
                </StackPanel>
            </DockPanel>
        </Border>

        <!-- Row 2: Connection & Scope Bar -->
        <Border Grid.Row="2" Background="White" BorderBrush="#DDE3EC" BorderThickness="0,0,0,1" Padding="14,8">
            <DockPanel LastChildFill="True">
                <StackPanel DockPanel.Dock="Right" Orientation="Horizontal" VerticalAlignment="Center">
                    <Button x:Name="BtnRunAudit" Content="Run Audit" Style="{StaticResource BtnPrimary}" Width="105" Margin="0,0,6,0" IsEnabled="False"/>
                    <Button x:Name="BtnCancelAudit" Content="Cancel" Style="{StaticResource BtnDanger}" Width="76" Visibility="Collapsed"/>
                </StackPanel>
                <StackPanel Orientation="Horizontal" VerticalAlignment="Center">
                    <TextBlock Text="Tenant ID:" VerticalAlignment="Center" FontSize="11.5" Foreground="#475569" Margin="0,0,5,0"/>
                    <TextBox x:Name="TxtTenantId" Width="170" Height="26" VerticalContentAlignment="Center" Padding="6,0" FontSize="11.5"
                             BorderBrush="#CBD5E1" ToolTip="Optional Entra ID Tenant GUID or domain name"/>
                    <Button x:Name="BtnConnectAzure" Content="Connect Azure" Style="{StaticResource BtnPrimary}" Margin="6,0,4,0"/>
                    <Button x:Name="BtnDemoMode" Content="Demo Mode" Style="{StaticResource BtnSecondary}" Margin="0,0,4,0"/>
                    <Button x:Name="BtnDisconnect" Content="Disconnect" Style="{StaticResource BtnSecondary}" Margin="0,0,12,0" IsEnabled="False"/>
                    <Button x:Name="BtnSubscriptions" Content="Subscriptions (0)" Style="{StaticResource BtnSecondary}" Margin="0,0,10,0" IsEnabled="False"/>
                    <Popup x:Name="PopSubscriptions" PlacementTarget="{Binding ElementName=BtnSubscriptions}" Placement="Bottom" StaysOpen="False" AllowsTransparency="True">
                        <Border Background="White" BorderBrush="#94A3B8" BorderThickness="1" CornerRadius="6" Padding="10" Width="390">
                            <StackPanel>
                                <DockPanel Margin="0,0,0,6">
                                    <TextBlock Text="Select Subscriptions to Audit" FontWeight="SemiBold" FontSize="12" Foreground="#0B1F3A"/>
                                    <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
                                        <Button x:Name="BtnSubsAll" Content="All" Style="{StaticResource BtnSecondary}" Padding="7,2" FontSize="10.5" Margin="0,0,4,0"/>
                                        <Button x:Name="BtnSubsNone" Content="None" Style="{StaticResource BtnSecondary}" Padding="7,2" FontSize="10.5"/>
                                    </StackPanel>
                                </DockPanel>
                                <ListBox x:Name="LstSubscriptions" MaxHeight="240" BorderBrush="#DDE3EC"/>
                            </StackPanel>
                        </Border>
                    </Popup>
                    <Border Background="#F1F5F9" CornerRadius="4" Padding="8,4">
                        <TextBlock x:Name="TxtConnectionStatus" Text="Not connected" FontSize="11.5" Foreground="#475569" FontWeight="SemiBold"/>
                    </Border>
                </StackPanel>
            </DockPanel>
        </Border>

        <!-- Row 3: Auditor Modules, Snapshot Age & Currency Bar -->
        <Border Grid.Row="3" Background="#F8FAFC" BorderBrush="#DDE3EC" BorderThickness="0,0,0,1" Padding="14,6">
            <DockPanel LastChildFill="True">
                <StackPanel DockPanel.Dock="Right" Orientation="Horizontal" VerticalAlignment="Center">
                    <CheckBox x:Name="ChkLivePricing" Content="Live API Prices" VerticalAlignment="Center" Margin="0,0,12,0" FontSize="11" ToolTip="Query public Azure Retail Prices API (prices.azure.com) for disk rates during live scans"/>
                    <TextBlock Text="Currency:" VerticalAlignment="Center" FontSize="11" Foreground="#475569" FontWeight="SemiBold" Margin="0,0,5,0"/>
                    <ComboBox x:Name="CmbCurrency" Width="145" Height="23" FontSize="11" VerticalContentAlignment="Center"
                              ToolTip="Display currency for estimated cost savings (auto-detected from Windows region)"/>
                    <TextBlock Text="FX:" VerticalAlignment="Center" FontSize="11" Foreground="#475569" Margin="8,0,3,0" ToolTip="Editable USD to selected currency FX rate override"/>
                    <TextBox x:Name="TxtFxRate" Width="54" Height="23" FontSize="11" VerticalContentAlignment="Center" HorizontalContentAlignment="Center" BorderBrush="#CBD5E1" ToolTip="FX multiplier applied to USD base estimates"/>
                </StackPanel>
                <WrapPanel Orientation="Horizontal" VerticalAlignment="Center">
                    <TextBlock Text="Auditors:" FontWeight="SemiBold" FontSize="11.5" Foreground="#334155" VerticalAlignment="Center" Margin="0,0,8,0"/>
                    <CheckBox x:Name="ChkUnused" Content="Unused Resources" IsChecked="True" VerticalAlignment="Center" Margin="0,0,10,0" FontSize="11.5"/>
                    <CheckBox x:Name="ChkVmInventory" Content="VM Inventory" IsChecked="True" VerticalAlignment="Center" Margin="0,0,10,0" FontSize="11.5"/>
                    <CheckBox x:Name="ChkRbac" Content="RBAC Auditor" IsChecked="True" VerticalAlignment="Center" Margin="0,0,10,0" FontSize="11.5"/>
                    <CheckBox x:Name="ChkPublicExposure" Content="Public Exposure" IsChecked="True" VerticalAlignment="Center" Margin="0,0,10,0" FontSize="11.5"/>
                    <CheckBox x:Name="ChkStorage" Content="Storage Security" IsChecked="True" VerticalAlignment="Center" Margin="0,0,14,0" FontSize="11.5"/>
                    <TextBlock Text="Snapshot Age (d):" VerticalAlignment="Center" FontSize="11" Foreground="#64748B" Margin="0,0,4,0"/>
                    <TextBox x:Name="TxtSnapshotDays" Width="42" Height="22" Text="90" VerticalContentAlignment="Center" HorizontalContentAlignment="Center" FontSize="11" BorderBrush="#CBD5E1"/>
                </WrapPanel>
            </DockPanel>
        </Border>

        <!-- Row 4: Reports Folder, Exceptions & Exports Toolbar -->
        <Border Grid.Row="4" Background="#F1F5F9" BorderBrush="#DDE3EC" BorderThickness="0,0,0,1" Padding="14,5">
            <DockPanel LastChildFill="True">
                <StackPanel DockPanel.Dock="Right" Orientation="Horizontal" VerticalAlignment="Center">
                    <CheckBox x:Name="ChkMaskPii" Content="Mask PII" VerticalAlignment="Center" Margin="0,0,10,0" FontSize="11" ToolTip="Apply fresh salted SHA-256 pseudonyms to identities, emails, tenant &amp; subscription IDs on export"/>
                    <Button x:Name="BtnExportAll" Content="Export All" Style="{StaticResource BtnPrimary}" Padding="10,4" FontSize="11.5" Margin="0,0,6,0" IsEnabled="False" ToolTip="Export HTML, Markdown, 7 CSVs, JSON, and Remediation .ps1 into one folder"/>
                    <Button x:Name="BtnExportHtml" Content="HTML" Style="{StaticResource BtnSecondary}" Padding="9,4" Margin="0,0,4,0" IsEnabled="False"/>
                    <Button x:Name="BtnExportMarkdown" Content="MD" Style="{StaticResource BtnSecondary}" Padding="9,4" Margin="0,0,4,0" IsEnabled="False" ToolTip="Export GitHub-Flavored Markdown report (.md)"/>
                    <Button x:Name="BtnExportCsv" Content="CSVs" Style="{StaticResource BtnSecondary}" Padding="9,4" Margin="0,0,4,0" IsEnabled="False"/>
                    <Button x:Name="BtnExportExcel" Content="XLSX" Style="{StaticResource BtnSecondary}" Padding="9,4" Margin="0,0,4,0" IsEnabled="False" ToolTip="Export styled Excel workbook (uses optional ImportExcel module)"/>
                    <Button x:Name="BtnExportJson" Content="JSON" Style="{StaticResource BtnSecondary}" Padding="9,4" Margin="0,0,4,0" IsEnabled="False"/>
                    <Button x:Name="BtnExportRemediation" Content="Remediation .ps1" Style="{StaticResource BtnSecondary}" Padding="9,4" IsEnabled="False"/>
                </StackPanel>
                <StackPanel Orientation="Horizontal" VerticalAlignment="Center">
                    <TextBlock Text="Reports:" VerticalAlignment="Center" FontSize="11" Foreground="#475569" FontWeight="SemiBold" Margin="0,0,4,0"/>
                    <TextBox x:Name="TxtOutputDir" Width="210" Height="22" VerticalContentAlignment="Center" FontSize="11" BorderBrush="#CBD5E1" Padding="4,0"/>
                    <Button x:Name="BtnBrowseOutput" Content="..." Style="{StaticResource BtnSecondary}" Padding="7,1" Height="22" Margin="3,0,14,0" ToolTip="Choose output folder"/>
                    <TextBlock Text="Exceptions:" VerticalAlignment="Center" FontSize="11" Foreground="#475569" FontWeight="SemiBold" Margin="0,0,4,0"/>
                    <TextBox x:Name="TxtExceptionsFile" Width="170" Height="22" VerticalContentAlignment="Center" FontSize="11" BorderBrush="#CBD5E1" Padding="4,0" ToolTip="Optional exceptions.json file for accepted-risk suppressions"/>
                    <Button x:Name="BtnBrowseExceptions" Content="..." Style="{StaticResource BtnSecondary}" Padding="7,1" Height="22" Margin="3,0,2,0" ToolTip="Select exceptions.json file"/>
                    <Button x:Name="BtnClearExceptions" Content="X" Style="{StaticResource BtnSecondary}" Padding="6,1" Height="22" ToolTip="Clear exceptions file"/>
                </StackPanel>
            </DockPanel>
        </Border>

        <!-- Row 5: KPI Summary Cards -->
        <UniformGrid Grid.Row="5" Rows="1" Columns="6" Margin="14,10,4,8">
            <Border x:Name="CardScore" Style="{StaticResource KpiCard}" BorderBrush="#0078D4">
                <StackPanel>
                    <TextBlock Text="POSTURE SCORE" FontSize="10" FontWeight="Bold" Foreground="#64748B"/>
                    <TextBlock x:Name="KpiScoreVal" Text="—" FontSize="22" FontWeight="Bold" Foreground="#0B1F3A" Margin="0,2,0,0"/>
                    <TextBlock x:Name="KpiScoreSub" Text="Run audit to score" FontSize="10.5" Foreground="#64748B"/>
                </StackPanel>
            </Border>
            <Border Style="{StaticResource KpiCard}" BorderBrush="#C50F1F">
                <StackPanel>
                    <TextBlock Text="TOTAL FINDINGS" FontSize="10" FontWeight="Bold" Foreground="#64748B"/>
                    <TextBlock x:Name="KpiFindingsVal" Text="0" FontSize="22" FontWeight="Bold" Foreground="#C50F1F" Margin="0,2,0,0"/>
                    <TextBlock x:Name="KpiFindingsSub" Text="0 Critical • 0 High" FontSize="10.5" Foreground="#64748B"/>
                </StackPanel>
            </Border>
            <Border Style="{StaticResource KpiCard}" BorderBrush="#CA5010">
                <StackPanel>
                    <TextBlock Text="UNUSED RESOURCES" FontSize="10" FontWeight="Bold" Foreground="#64748B"/>
                    <TextBlock x:Name="KpiUnusedVal" Text="0" FontSize="22" FontWeight="Bold" Foreground="#0B1F3A" Margin="0,2,0,0"/>
                    <TextBlock x:Name="KpiUnusedSub" Text="Est. $0.00/mo waste" FontSize="10.5" Foreground="#64748B"/>
                </StackPanel>
            </Border>
            <Border Style="{StaticResource KpiCard}" BorderBrush="#0E7A7D">
                <StackPanel>
                    <TextBlock Text="VIRTUAL MACHINES" FontSize="10" FontWeight="Bold" Foreground="#64748B"/>
                    <TextBlock x:Name="KpiVmVal" Text="0" FontSize="22" FontWeight="Bold" Foreground="#0B1F3A" Margin="0,2,0,0"/>
                    <TextBlock x:Name="KpiVmSub" Text="0 running • 0 dealloc." FontSize="10.5" Foreground="#64748B"/>
                </StackPanel>
            </Border>
            <Border Style="{StaticResource KpiCard}" BorderBrush="#7A3E9D">
                <StackPanel>
                    <TextBlock Text="PRIVILEGED RBAC" FontSize="10" FontWeight="Bold" Foreground="#64748B"/>
                    <TextBlock x:Name="KpiRbacVal" Text="0" FontSize="22" FontWeight="Bold" Foreground="#0B1F3A" Margin="0,2,0,0"/>
                    <TextBlock x:Name="KpiRbacSub" Text="0 total assignments" FontSize="10.5" Foreground="#64748B"/>
                </StackPanel>
            </Border>
            <Border Style="{StaticResource KpiCard}" BorderBrush="#B47B00">
                <StackPanel>
                    <TextBlock Text="EXPOSURE &amp; STORAGE" FontSize="10" FontWeight="Bold" Foreground="#64748B"/>
                    <TextBlock x:Name="KpiExpStorageVal" Text="0 / 0" FontSize="22" FontWeight="Bold" Foreground="#0B1F3A" Margin="0,2,0,0"/>
                    <TextBlock x:Name="KpiExpStorageSub" Text="Risky NSG / High-risk SA" FontSize="10.5" Foreground="#64748B"/>
                </StackPanel>
            </Border>
        </UniformGrid>

        <!-- Row 6: Tabbed Workspace -->
        <TabControl x:Name="MainTabs" Grid.Row="6" Margin="14,0,14,8" Background="Transparent" BorderThickness="0">

            <!-- TAB 1: OVERVIEW -->
            <TabItem Header="  Overview  ">
                <ScrollViewer VerticalScrollBarVisibility="Auto" Padding="0,8,0,0">
                    <StackPanel>
                        <Grid Margin="0,0,0,12">
                            <Grid.ColumnDefinitions>
                                <ColumnDefinition Width="*"/>
                                <ColumnDefinition Width="12"/>
                                <ColumnDefinition Width="*"/>
                            </Grid.ColumnDefinitions>
                            <Border Grid.Column="0" Style="{StaticResource CardBorder}">
                                <StackPanel>
                                    <TextBlock Text="Findings by Severity" FontSize="13.5" FontWeight="SemiBold" Foreground="#0B1F3A" Margin="0,0,0,8"/>
                                    <StackPanel x:Name="PnlSeverityBars"/>
                                </StackPanel>
                            </Border>
                            <Border Grid.Column="2" Style="{StaticResource CardBorder}">
                                <StackPanel>
                                    <TextBlock Text="Findings by Auditor Module" FontSize="13.5" FontWeight="SemiBold" Foreground="#0B1F3A" Margin="0,0,0,8"/>
                                    <StackPanel x:Name="PnlAuditorBars"/>
                                </StackPanel>
                            </Border>
                        </Grid>

                        <Grid Margin="0,0,0,12">
                            <Grid.ColumnDefinitions>
                                <ColumnDefinition Width="*"/>
                                <ColumnDefinition Width="12"/>
                                <ColumnDefinition Width="*"/>
                            </Grid.ColumnDefinitions>
                            <Border Grid.Column="0" Style="{StaticResource CardBorder}">
                                <StackPanel>
                                    <TextBlock Text="Subscription Coverage" FontSize="13.5" FontWeight="SemiBold" Foreground="#0B1F3A" Margin="0,0,0,6"/>
                                    <DataGrid x:Name="GridOverviewSubs" Height="150">
                                        <DataGrid.Columns>
                                            <DataGridTextColumn Header="Subscription" Binding="{Binding Name}" Width="180"/>
                                            <DataGridTextColumn Header="ID" Binding="{Binding Id}" Width="*"/>
                                            <DataGridTextColumn Header="Status" Binding="{Binding Status}" Width="115"/>
                                        </DataGrid.Columns>
                                    </DataGrid>
                                </StackPanel>
                            </Border>
                            <Border Grid.Column="2" Style="{StaticResource CardBorder}">
                                <StackPanel>
                                    <DockPanel Margin="0,0,0,6">
                                        <StackPanel DockPanel.Dock="Right" Orientation="Horizontal" VerticalAlignment="Center">
                                            <CheckBox x:Name="ChkUpdateAz" Content="Update existing" FontSize="10.5" VerticalAlignment="Center" Margin="0,0,6,0" ToolTip="Allow updating already-installed Az modules when installing selected/core"/>
                                            <Button x:Name="BtnCheckUpdates" Content="Check Updates" Style="{StaticResource BtnSecondary}" Padding="7,3" FontSize="10.5" Margin="0,0,4,0" ToolTip="Query PSGallery for newer versions of installed Az modules"/>
                                            <Button x:Name="BtnInstallCoreAz" Content="Install Core Az" Style="{StaticResource BtnPrimary}" Padding="8,3" FontSize="10.5" Margin="0,0,4,0" ToolTip="Install missing required/core Az modules (CurrentUser)"/>
                                            <Button x:Name="BtnInstallSelectedAz" Content="Install Selected" Style="{StaticResource BtnSecondary}" Padding="8,3" FontSize="10.5" Margin="0,0,4,0" ToolTip="Install/update checked modules from PSGallery (CurrentUser)"/>
                                            <Button x:Name="BtnRefreshModules" Content="Refresh" Style="{StaticResource BtnSecondary}" Padding="7,3" FontSize="10.5" ToolTip="Re-scan installed Az modules"/>
                                        </StackPanel>
                                        <TextBlock Text="Az PowerShell Module Readiness" FontSize="13.5" FontWeight="SemiBold" Foreground="#0B1F3A" VerticalAlignment="Center"/>
                                    </DockPanel>
                                    <DataGrid x:Name="GridModules" Height="150" IsReadOnly="False">
                                        <DataGrid.Columns>
                                            <DataGridCheckBoxColumn Header="" Binding="{Binding Selected, UpdateSourceTrigger=PropertyChanged}" Width="28"/>
                                            <DataGridTextColumn Header="Module" Binding="{Binding Module}" Width="118" IsReadOnly="True"/>
                                            <DataGridTextColumn Header="Installed" Binding="{Binding Installed}" Width="58" IsReadOnly="True"/>
                                            <DataGridTextColumn Header="Version" Binding="{Binding Version}" Width="74" IsReadOnly="True"/>
                                            <DataGridTextColumn Header="Latest" Binding="{Binding LatestVersion}" Width="74" IsReadOnly="True"/>
                                            <DataGridTextColumn Header="Role" Binding="{Binding Role}" Width="*" IsReadOnly="True"/>
                                        </DataGrid.Columns>
                                    </DataGrid>
                                </StackPanel>
                            </Border>
                        </Grid>

                        <Border Style="{StaticResource CardBorder}">
                            <StackPanel>
                                <TextBlock Text="Top Priority Findings (Click 'All Findings' for full search &amp; detail inspector)" FontSize="13.5" FontWeight="SemiBold" Foreground="#0B1F3A" Margin="0,0,0,6"/>
                                <DataGrid x:Name="GridTopFindings" Height="220">
                                    <DataGrid.Columns>
                                        <DataGridTextColumn Header="Severity" Binding="{Binding Severity}" Width="72" CellStyle="{StaticResource SeverityCell}"/>
                                        <DataGridTextColumn Header="Auditor" Binding="{Binding Auditor}" Width="165"/>
                                        <DataGridTextColumn Header="Subscription" Binding="{Binding SubscriptionName}" Width="150"/>
                                        <DataGridTextColumn Header="Resource" Binding="{Binding ResourceName}" Width="180"/>
                                        <DataGridTextColumn Header="Issue" Binding="{Binding Issue}" Width="*"/>
                                        <DataGridTextColumn Header="CIS" Binding="{Binding CisRef}" Width="65"/>
                                    </DataGrid.Columns>
                                </DataGrid>
                            </StackPanel>
                        </Border>
                    </StackPanel>
                </ScrollViewer>
            </TabItem>

            <!-- TAB 2: ALL FINDINGS -->
            <TabItem Header="  All Findings  ">
                <Grid Margin="0,8,0,0">
                    <Grid.RowDefinitions>
                        <RowDefinition Height="Auto"/>
                        <RowDefinition Height="*"/>
                        <RowDefinition Height="Auto"/>
                    </Grid.RowDefinitions>
                    <StackPanel Grid.Row="0" Orientation="Horizontal" Margin="0,0,0,8">
                        <TextBlock Text="Severity:" VerticalAlignment="Center" FontSize="11.5" Margin="0,0,4,0"/>
                        <ComboBox x:Name="CmbFindSeverity" Width="105" Height="25" Margin="0,0,10,0">
                            <ComboBoxItem Content="All" IsSelected="True"/>
                            <ComboBoxItem Content="Critical"/>
                            <ComboBoxItem Content="High"/>
                            <ComboBoxItem Content="Medium"/>
                            <ComboBoxItem Content="Low"/>
                            <ComboBoxItem Content="Info"/>
                        </ComboBox>
                        <TextBlock Text="Auditor:" VerticalAlignment="Center" FontSize="11.5" Margin="0,0,4,0"/>
                        <ComboBox x:Name="CmbFindAuditor" Width="185" Height="25" Margin="0,0,10,0">
                            <ComboBoxItem Content="All" IsSelected="True"/>
                            <ComboBoxItem Content="Unused Resource Detector"/>
                            <ComboBoxItem Content="Azure VM Inventory"/>
                            <ComboBoxItem Content="Azure RBAC Auditor"/>
                            <ComboBoxItem Content="Public Exposure Auditor"/>
                            <ComboBoxItem Content="Storage Security Auditor"/>
                        </ComboBox>
                        <TextBlock Text="Sub:" VerticalAlignment="Center" FontSize="11.5" Margin="0,0,4,0"/>
                        <ComboBox x:Name="CmbFindSub" Width="145" Height="25" Margin="0,0,10,0">
                            <ComboBoxItem Content="All" IsSelected="True"/>
                        </ComboBox>
                        <TextBlock Text="Search:" VerticalAlignment="Center" FontSize="11.5" Margin="0,0,4,0"/>
                        <TextBox x:Name="TxtFindSearch" Width="210" Height="25" VerticalContentAlignment="Center" Padding="6,0" BorderBrush="#CBD5E1"/>
                        <CheckBox x:Name="ChkShowSuppressed" Content="Show suppressed" VerticalAlignment="Center" Margin="10,0,0,0" FontSize="11"/>
                        <TextBlock x:Name="TxtFindCount" Text="" VerticalAlignment="Center" Margin="12,0,0,0" FontSize="11.5" Foreground="#64748B"/>
                    </StackPanel>
                    <DataGrid x:Name="GridFindings" Grid.Row="1">
                        <DataGrid.Columns>
                            <DataGridTextColumn Header="ID" Binding="{Binding FindingId}" Width="100"/>
                            <DataGridTextColumn Header="Severity" Binding="{Binding Severity}" Width="72" CellStyle="{StaticResource SeverityCell}"/>
                            <DataGridTextColumn Header="Auditor" Binding="{Binding Auditor}" Width="160"/>
                            <DataGridTextColumn Header="Category" Binding="{Binding Category}" Width="135"/>
                            <DataGridTextColumn Header="Subscription" Binding="{Binding SubscriptionName}" Width="140"/>
                            <DataGridTextColumn Header="Resource" Binding="{Binding ResourceName}" Width="165"/>
                            <DataGridTextColumn Header="Issue" Binding="{Binding Issue}" Width="*"/>
                            <DataGridTextColumn x:Name="ColFindingsCost" Header="Est/mo" Binding="{Binding EstCostDisplay}" Width="82"/>
                            <DataGridTextColumn Header="CIS" Binding="{Binding CisRef}" Width="62"/>
                        </DataGrid.Columns>
                    </DataGrid>
                    <Border Grid.Row="2" Style="{StaticResource CardBorder}" Margin="0,8,0,0" Padding="10">
                        <Grid>
                            <Grid.ColumnDefinitions>
                                <ColumnDefinition Width="*"/>
                                <ColumnDefinition Width="Auto"/>
                            </Grid.ColumnDefinitions>
                            <StackPanel Grid.Column="0">
                                <TextBlock x:Name="TxtDetailHeader" Text="Select a finding to inspect full details and remediation guidance." FontWeight="SemiBold" FontSize="12" Foreground="#0B1F3A"/>
                                <TextBlock x:Name="TxtDetailBody" Text="" FontSize="11.5" Foreground="#334155" TextWrapping="Wrap" Margin="0,3,0,0"/>
                                <TextBlock x:Name="TxtDetailRec" Text="" FontSize="11.5" Foreground="#0E7A0D" TextWrapping="Wrap" Margin="0,3,0,0" FontWeight="SemiBold"/>
                            </StackPanel>
                            <StackPanel Grid.Column="1" VerticalAlignment="Center" Margin="12,0,0,0">
                                <Button x:Name="BtnCopyResourceId" Content="Copy Resource ID" Style="{StaticResource BtnSecondary}" Margin="0,0,0,4"/>
                                <Button x:Name="BtnCopyRec" Content="Copy Remediation" Style="{StaticResource BtnSecondary}"/>
                            </StackPanel>
                        </Grid>
                    </Border>
                </Grid>
            </TabItem>

            <!-- TAB 3: UNUSED RESOURCES -->
            <TabItem Header="  Unused Resources  ">
                <Grid Margin="0,8,0,0">
                    <Grid.RowDefinitions>
                        <RowDefinition Height="Auto"/>
                        <RowDefinition Height="*"/>
                    </Grid.RowDefinitions>
                    <StackPanel Grid.Row="0" Orientation="Horizontal" Margin="0,0,0,8">
                        <TextBlock Text="Type:" VerticalAlignment="Center" FontSize="11.5" Margin="0,0,4,0"/>
                        <ComboBox x:Name="CmbUnusedType" Width="155" Height="25" Margin="0,0,10,0">
                            <ComboBoxItem Content="All" IsSelected="True"/>
                            <ComboBoxItem Content="Managed Disk"/>
                            <ComboBoxItem Content="Public IP"/>
                            <ComboBoxItem Content="Network Interface"/>
                            <ComboBoxItem Content="NSG"/>
                            <ComboBoxItem Content="Disk Snapshot"/>
                            <ComboBoxItem Content="Load Balancer"/>
                            <ComboBoxItem Content="Route Table"/>
                            <ComboBoxItem Content="NAT Gateway"/>
                            <ComboBoxItem Content="App Service Plan"/>
                            <ComboBoxItem Content="Resource Group"/>
                            <ComboBoxItem Content="Availability Set"/>
                            <ComboBoxItem Content="Deallocated VM"/>
                        </ComboBox>
                        <TextBlock Text="Sub:" VerticalAlignment="Center" FontSize="11.5" Margin="0,0,4,0"/>
                        <ComboBox x:Name="CmbUnusedSub" Width="145" Height="25" Margin="0,0,10,0">
                            <ComboBoxItem Content="All" IsSelected="True"/>
                        </ComboBox>
                        <TextBlock Text="Search:" VerticalAlignment="Center" FontSize="11.5" Margin="0,0,4,0"/>
                        <TextBox x:Name="TxtUnusedSearch" Width="210" Height="25" VerticalContentAlignment="Center" Padding="6,0" BorderBrush="#CBD5E1"/>
                        <TextBlock x:Name="TxtUnusedSummary" Text="" VerticalAlignment="Center" Margin="12,0,0,0" FontSize="11.5" FontWeight="SemiBold" Foreground="#CA5010"/>
                    </StackPanel>
                    <DataGrid x:Name="GridUnused" Grid.Row="1">
                        <DataGrid.Columns>
                            <DataGridTextColumn Header="Severity" Binding="{Binding Severity}" Width="70" CellStyle="{StaticResource SeverityCell}"/>
                            <DataGridTextColumn Header="Type" Binding="{Binding ResourceType}" Width="125"/>
                            <DataGridTextColumn Header="Resource Name" Binding="{Binding ResourceName}" Width="190"/>
                            <DataGridTextColumn Header="Subscription" Binding="{Binding SubscriptionName}" Width="145"/>
                            <DataGridTextColumn Header="Resource Group" Binding="{Binding ResourceGroup}" Width="135"/>
                            <DataGridTextColumn Header="Location" Binding="{Binding Location}" Width="88"/>
                            <DataGridTextColumn Header="Details" Binding="{Binding Details}" Width="210"/>
                            <DataGridTextColumn Header="Age (d)" Binding="{Binding AgeDays}" Width="58"/>
                            <DataGridTextColumn x:Name="ColUnusedCost" Header="Est/mo" Binding="{Binding EstCostDisplay}" Width="82"/>
                            <DataGridTextColumn Header="Recommendation" Binding="{Binding Recommendation}" Width="*"/>
                        </DataGrid.Columns>
                    </DataGrid>
                </Grid>
            </TabItem>

            <!-- TAB 4: VM INVENTORY -->
            <TabItem Header="  VM Inventory  ">
                <Grid Margin="0,8,0,0">
                    <Grid.RowDefinitions>
                        <RowDefinition Height="Auto"/>
                        <RowDefinition Height="*"/>
                    </Grid.RowDefinitions>
                    <StackPanel Grid.Row="0" Orientation="Horizontal" Margin="0,0,0,8">
                        <TextBlock Text="Power State:" VerticalAlignment="Center" FontSize="11.5" Margin="0,0,4,0"/>
                        <ComboBox x:Name="CmbVmPower" Width="120" Height="25" Margin="0,0,10,0">
                            <ComboBoxItem Content="All" IsSelected="True"/>
                            <ComboBoxItem Content="running"/>
                            <ComboBoxItem Content="deallocated"/>
                            <ComboBoxItem Content="stopped"/>
                            <ComboBoxItem Content="unknown"/>
                        </ComboBox>
                        <TextBlock Text="OS:" VerticalAlignment="Center" FontSize="11.5" Margin="0,0,4,0"/>
                        <ComboBox x:Name="CmbVmOs" Width="105" Height="25" Margin="0,0,10,0">
                            <ComboBoxItem Content="All" IsSelected="True"/>
                            <ComboBoxItem Content="Windows"/>
                            <ComboBoxItem Content="Linux"/>
                        </ComboBox>
                        <TextBlock Text="Sub:" VerticalAlignment="Center" FontSize="11.5" Margin="0,0,4,0"/>
                        <ComboBox x:Name="CmbVmSub" Width="145" Height="25" Margin="0,0,10,0">
                            <ComboBoxItem Content="All" IsSelected="True"/>
                        </ComboBox>
                        <TextBlock Text="Search:" VerticalAlignment="Center" FontSize="11.5" Margin="0,0,4,0"/>
                        <TextBox x:Name="TxtVmSearch" Width="210" Height="25" VerticalContentAlignment="Center" Padding="6,0" BorderBrush="#CBD5E1"/>
                        <TextBlock x:Name="TxtVmSummary" Text="" VerticalAlignment="Center" Margin="12,0,0,0" FontSize="11.5" Foreground="#64748B"/>
                    </StackPanel>
                    <DataGrid x:Name="GridVms" Grid.Row="1">
                        <DataGrid.Columns>
                            <DataGridTextColumn Header="VM Name" Binding="{Binding VmName}" Width="140"/>
                            <DataGridTextColumn Header="Subscription" Binding="{Binding SubscriptionName}" Width="135"/>
                            <DataGridTextColumn Header="Resource Group" Binding="{Binding ResourceGroup}" Width="120"/>
                            <DataGridTextColumn Header="Power State" Binding="{Binding PowerState}" Width="88" CellStyle="{StaticResource PowerStateCell}"/>
                            <DataGridTextColumn Header="VM Size" Binding="{Binding VmSize}" Width="125"/>
                            <DataGridTextColumn Header="vCPU" Binding="{Binding vCpus}" Width="46"/>
                            <DataGridTextColumn Header="RAM GB" Binding="{Binding MemoryGB}" Width="56"/>
                            <DataGridTextColumn Header="OS" Binding="{Binding OsType}" Width="66"/>
                            <DataGridTextColumn Header="OS Image" Binding="{Binding OsOffer}" Width="155"/>
                            <DataGridTextColumn Header="OS GB" Binding="{Binding OsDiskSizeGB}" Width="52"/>
                            <DataGridTextColumn Header="Data Disks" Binding="{Binding DataDiskCount}" Width="66"/>
                            <DataGridTextColumn Header="Data GB" Binding="{Binding DataDiskTotalGB}" Width="60"/>
                            <DataGridTextColumn Header="Private IP" Binding="{Binding PrivateIps}" Width="95"/>
                            <DataGridTextColumn Header="Public IP" Binding="{Binding PublicIps}" Width="155"/>
                            <DataGridTextColumn Header="VNet / Subnet" Binding="{Binding Subnet}" Width="105"/>
                            <DataGridTextColumn Header="NSG" Binding="{Binding NsgName}" Width="110"/>
                            <DataGridTextColumn Header="Identity" Binding="{Binding ManagedIdentity}" Width="100"/>
                        </DataGrid.Columns>
                    </DataGrid>
                </Grid>
            </TabItem>

            <!-- TAB 5: RBAC AUDITOR -->
            <TabItem Header="  RBAC Auditor  ">
                <Grid Margin="0,8,0,0">
                    <Grid.RowDefinitions>
                        <RowDefinition Height="Auto"/>
                        <RowDefinition Height="*"/>
                    </Grid.RowDefinitions>
                    <StackPanel Grid.Row="0" Orientation="Horizontal" Margin="0,0,0,8">
                        <TextBlock Text="Risk Level:" VerticalAlignment="Center" FontSize="11.5" Margin="0,0,4,0"/>
                        <ComboBox x:Name="CmbRbacRisk" Width="110" Height="25" Margin="0,0,10,0">
                            <ComboBoxItem Content="All" IsSelected="True"/>
                            <ComboBoxItem Content="Critical"/>
                            <ComboBoxItem Content="High"/>
                            <ComboBoxItem Content="Medium"/>
                            <ComboBoxItem Content="Standard"/>
                        </ComboBox>
                        <TextBlock Text="Object Type:" VerticalAlignment="Center" FontSize="11.5" Margin="0,0,4,0"/>
                        <ComboBox x:Name="CmbRbacType" Width="135" Height="25" Margin="0,0,10,0">
                            <ComboBoxItem Content="All" IsSelected="True"/>
                            <ComboBoxItem Content="User"/>
                            <ComboBoxItem Content="Group"/>
                            <ComboBoxItem Content="ServicePrincipal"/>
                            <ComboBoxItem Content="Unknown"/>
                        </ComboBox>
                        <TextBlock Text="Sub:" VerticalAlignment="Center" FontSize="11.5" Margin="0,0,4,0"/>
                        <ComboBox x:Name="CmbRbacSub" Width="145" Height="25" Margin="0,0,10,0">
                            <ComboBoxItem Content="All" IsSelected="True"/>
                        </ComboBox>
                        <TextBlock Text="Search:" VerticalAlignment="Center" FontSize="11.5" Margin="0,0,4,0"/>
                        <TextBox x:Name="TxtRbacSearch" Width="210" Height="25" VerticalContentAlignment="Center" Padding="6,0" BorderBrush="#CBD5E1"/>
                        <TextBlock x:Name="TxtRbacSummary" Text="" VerticalAlignment="Center" Margin="12,0,0,0" FontSize="11.5" Foreground="#64748B"/>
                    </StackPanel>
                    <DataGrid x:Name="GridRbac" Grid.Row="1">
                        <DataGrid.Columns>
                            <DataGridTextColumn Header="Risk" Binding="{Binding RiskLevel}" Width="74" CellStyle="{StaticResource RiskLevelCell}"/>
                            <DataGridTextColumn Header="Role Name" Binding="{Binding RoleName}" Width="195"/>
                            <DataGridTextColumn Header="Principal" Binding="{Binding PrincipalName}" Width="185"/>
                            <DataGridTextColumn Header="Type" Binding="{Binding ObjectType}" Width="110"/>
                            <DataGridTextColumn Header="Scope Level" Binding="{Binding ScopeLevel}" Width="105"/>
                            <DataGridTextColumn Header="Subscription" Binding="{Binding SubscriptionName}" Width="145"/>
                            <DataGridTextColumn Header="External" Binding="{Binding IsExternal}" Width="60"/>
                            <DataGridTextColumn Header="Orphaned" Binding="{Binding IsOrphaned}" Width="65"/>
                            <DataGridTextColumn Header="Flags" Binding="{Binding Flags}" Width="*"/>
                        </DataGrid.Columns>
                    </DataGrid>
                </Grid>
            </TabItem>

            <!-- TAB 6: PUBLIC EXPOSURE -->
            <TabItem Header="  Public Exposure  ">
                <Grid Margin="0,8,0,0">
                    <Grid.RowDefinitions>
                        <RowDefinition Height="Auto"/>
                        <RowDefinition Height="1*"/>
                        <RowDefinition Height="6"/>
                        <RowDefinition Height="Auto"/>
                        <RowDefinition Height="1.15*"/>
                    </Grid.RowDefinitions>
                    <DockPanel Grid.Row="0" Margin="0,0,0,4">
                        <TextBlock Text="Public IP Address Inventory" FontWeight="SemiBold" FontSize="13" Foreground="#0B1F3A" VerticalAlignment="Center"/>
                        <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
                            <TextBlock Text="Sub:" VerticalAlignment="Center" FontSize="11.5" Margin="0,0,4,0"/>
                            <ComboBox x:Name="CmbPubSub" Width="145" Height="24" Margin="0,0,10,0">
                                <ComboBoxItem Content="All" IsSelected="True"/>
                            </ComboBox>
                            <TextBlock Text="Search Exposure:" VerticalAlignment="Center" FontSize="11.5" Margin="0,0,5,0"/>
                            <TextBox x:Name="TxtPubSearch" Width="200" Height="24" VerticalContentAlignment="Center" Padding="6,0" BorderBrush="#CBD5E1"/>
                        </StackPanel>
                    </DockPanel>
                    <DataGrid x:Name="GridPublicIps" Grid.Row="1">
                        <DataGrid.Columns>
                            <DataGridTextColumn Header="Name" Binding="{Binding Name}" Width="165"/>
                            <DataGridTextColumn Header="IP Address" Binding="{Binding IpAddress}" Width="115"/>
                            <DataGridTextColumn Header="SKU" Binding="{Binding SkuName}" Width="75"/>
                            <DataGridTextColumn Header="Allocation" Binding="{Binding AllocationMethod}" Width="78"/>
                            <DataGridTextColumn Header="Status" Binding="{Binding Status}" Width="82"/>
                            <DataGridTextColumn Header="Subscription" Binding="{Binding SubscriptionName}" Width="140"/>
                            <DataGridTextColumn Header="Resource Group" Binding="{Binding ResourceGroup}" Width="130"/>
                            <DataGridTextColumn Header="Associated To" Binding="{Binding AssociatedTo}" Width="240"/>
                            <DataGridTextColumn Header="FQDN" Binding="{Binding Fqdn}" Width="*"/>
                        </DataGrid.Columns>
                    </DataGrid>
                    <GridSplitter Grid.Row="2" Height="6" HorizontalAlignment="Stretch" Background="Transparent" Cursor="SizeNS"/>
                    <TextBlock Grid.Row="3" Text="Risky Inbound NSG Rules (Internet / Any Source)" FontWeight="SemiBold" FontSize="13" Foreground="#0B1F3A" Margin="0,2,0,4"/>
                    <DataGrid x:Name="GridNsgRules" Grid.Row="4">
                        <DataGrid.Columns>
                            <DataGridTextColumn Header="Severity" Binding="{Binding Severity}" Width="72" CellStyle="{StaticResource SeverityCell}"/>
                            <DataGridTextColumn Header="NSG Name" Binding="{Binding NsgName}" Width="145"/>
                            <DataGridTextColumn Header="Rule Name" Binding="{Binding RuleName}" Width="165"/>
                            <DataGridTextColumn Header="Prio" Binding="{Binding Priority}" Width="46"/>
                            <DataGridTextColumn Header="Proto" Binding="{Binding Protocol}" Width="48"/>
                            <DataGridTextColumn Header="Source" Binding="{Binding Source}" Width="90"/>
                            <DataGridTextColumn Header="Dst Ports" Binding="{Binding DestinationPorts}" Width="95"/>
                            <DataGridTextColumn Header="Exposed Services" Binding="{Binding ExposedServices}" Width="195"/>
                            <DataGridTextColumn Header="Exposure State" Binding="{Binding ExposureState}" Width="165"/>
                            <DataGridTextColumn Header="Attached To" Binding="{Binding AttachedTo}" Width="*"/>
                        </DataGrid.Columns>
                    </DataGrid>
                </Grid>
            </TabItem>

            <!-- TAB 7: STORAGE SECURITY -->
            <TabItem Header="  Storage Security  ">
                <Grid Margin="0,8,0,0">
                    <Grid.RowDefinitions>
                        <RowDefinition Height="Auto"/>
                        <RowDefinition Height="*"/>
                    </Grid.RowDefinitions>
                    <StackPanel Grid.Row="0" Orientation="Horizontal" Margin="0,0,0,8">
                        <TextBlock Text="Risk Level:" VerticalAlignment="Center" FontSize="11.5" Margin="0,0,4,0"/>
                        <ComboBox x:Name="CmbSaRisk" Width="110" Height="25" Margin="0,0,10,0">
                            <ComboBoxItem Content="All" IsSelected="True"/>
                            <ComboBoxItem Content="Critical"/>
                            <ComboBoxItem Content="High"/>
                            <ComboBoxItem Content="Medium"/>
                            <ComboBoxItem Content="Low"/>
                            <ComboBoxItem Content="Info"/>
                        </ComboBox>
                        <TextBlock Text="Sub:" VerticalAlignment="Center" FontSize="11.5" Margin="0,0,4,0"/>
                        <ComboBox x:Name="CmbSaSub" Width="145" Height="25" Margin="0,0,10,0">
                            <ComboBoxItem Content="All" IsSelected="True"/>
                        </ComboBox>
                        <TextBlock Text="Search:" VerticalAlignment="Center" FontSize="11.5" Margin="0,0,4,0"/>
                        <TextBox x:Name="TxtSaSearch" Width="210" Height="25" VerticalContentAlignment="Center" Padding="6,0" BorderBrush="#CBD5E1"/>
                        <TextBlock x:Name="TxtSaSummary" Text="" VerticalAlignment="Center" Margin="12,0,0,0" FontSize="11.5" Foreground="#64748B"/>
                    </StackPanel>
                    <DataGrid x:Name="GridStorage" Grid.Row="1">
                        <DataGrid.Columns>
                            <DataGridTextColumn Header="Risk" Binding="{Binding RiskLevel}" Width="68" CellStyle="{StaticResource RiskLevelCell}"/>
                            <DataGridTextColumn Header="Storage Account" Binding="{Binding StorageAccountName}" Width="155"/>
                            <DataGridTextColumn Header="Subscription" Binding="{Binding SubscriptionName}" Width="135"/>
                            <DataGridTextColumn Header="Kind" Binding="{Binding Kind}" Width="75"/>
                            <DataGridTextColumn Header="SKU" Binding="{Binding Sku}" Width="98"/>
                            <DataGridTextColumn Header="HTTPS" Binding="{Binding HttpsOnly}" Width="54"/>
                            <DataGridTextColumn Header="Min TLS" Binding="{Binding MinTls}" Width="62"/>
                            <DataGridTextColumn Header="Blob Public" Binding="{Binding BlobPublicAccess}" Width="74"/>
                            <DataGridTextColumn Header="Public Containers" Binding="{Binding PublicContainers}" Width="155"/>
                            <DataGridTextColumn Header="Firewall" Binding="{Binding NetworkDefaultAction}" Width="62"/>
                            <DataGridTextColumn Header="PEs" Binding="{Binding PrivateEndpoints}" Width="38"/>
                            <DataGridTextColumn Header="Shared Key" Binding="{Binding SharedKeyAllowed}" Width="72"/>
                            <DataGridTextColumn Header="Soft Delete" Binding="{Binding SoftDelete}" Width="76"/>
                            <DataGridTextColumn Header="Issues Summary" Binding="{Binding FindingsSummary}" Width="*"/>
                        </DataGrid.Columns>
                    </DataGrid>
                </Grid>
            </TabItem>

            <!-- TAB 8: ACTIVITY LOG -->
            <TabItem Header="  Activity Log  ">
                <Grid Margin="0,8,0,0">
                    <Grid.RowDefinitions>
                        <RowDefinition Height="Auto"/>
                        <RowDefinition Height="*"/>
                    </Grid.RowDefinitions>
                    <DockPanel Grid.Row="0" Margin="0,0,0,8">
                        <StackPanel Orientation="Horizontal">
                            <TextBlock Text="Level:" VerticalAlignment="Center" FontSize="11.5" Margin="0,0,4,0"/>
                            <ComboBox x:Name="CmbLogLevel" Width="95" Height="25">
                                <ComboBoxItem Content="ALL" IsSelected="True"/>
                                <ComboBoxItem Content="INFO"/>
                                <ComboBoxItem Content="WARN"/>
                                <ComboBoxItem Content="ERROR"/>
                                <ComboBoxItem Content="SUCCESS"/>
                            </ComboBox>
                        </StackPanel>
                        <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
                            <Button x:Name="BtnCopyLog" Content="Copy Log" Style="{StaticResource BtnSecondary}" Margin="0,0,6,0"/>
                            <Button x:Name="BtnOpenReports" Content="Open Reports Folder" Style="{StaticResource BtnSecondary}"/>
                        </StackPanel>
                    </DockPanel>
                    <TextBox x:Name="TxtActivityLog" Grid.Row="1" IsReadOnly="True" VerticalScrollBarVisibility="Auto"
                             HorizontalScrollBarVisibility="Auto" FontFamily="Consolas" FontSize="11.5"
                             Background="#0F172A" Foreground="#E2E8F0" Padding="10" BorderThickness="0"/>
                </Grid>
            </TabItem>
        </TabControl>

        <!-- Row 7: Footer Status Bar -->
        <Border Grid.Row="7" Background="#E2E8F0" Padding="14,5">
            <DockPanel LastChildFill="True">
                <StackPanel DockPanel.Dock="Right" Orientation="Horizontal" VerticalAlignment="Center">
                    <TextBlock x:Name="TxtElapsed" Text="00:00" FontSize="11" Foreground="#475569" Margin="0,0,10,0" VerticalAlignment="Center"/>
                    <ProgressBar x:Name="PrgAudit" Width="180" Height="12" Minimum="0" Maximum="100" Value="0" VerticalAlignment="Center"/>
                </StackPanel>
                <TextBlock x:Name="TxtStatus" Text="Ready. Connect to Azure or click Demo Mode to explore synthetic findings."
                           FontSize="11.5" Foreground="#1E293B" VerticalAlignment="Center"/>
            </DockPanel>
        </Border>
    </Grid>
</Window>
'@

# Expected named controls verified during startup and -ValidateOnly
$script:ExpectedControls = @(
    'BdrDemoBanner','TxtVersionBadge','BtnRunAudit','BtnCancelAudit','TxtTenantId','BtnConnectAzure',
    'BtnDemoMode','BtnDisconnect','BtnSubscriptions','PopSubscriptions','BtnSubsAll','BtnSubsNone',
    'LstSubscriptions','TxtConnectionStatus','ChkMaskPii','BtnExportAll','BtnExportHtml','BtnExportMarkdown','BtnExportCsv','BtnExportExcel','BtnExportJson',
    'BtnExportRemediation','ChkUnused','ChkVmInventory','ChkRbac','ChkPublicExposure','ChkStorage','ChkLivePricing',
    'CmbCurrency','TxtFxRate','TxtSnapshotDays','TxtOutputDir','BtnBrowseOutput','TxtExceptionsFile','BtnBrowseExceptions','BtnClearExceptions',
    'CardScore','KpiScoreVal','KpiScoreSub',
    'KpiFindingsVal','KpiFindingsSub','KpiUnusedVal','KpiUnusedSub','KpiVmVal','KpiVmSub',
    'KpiRbacVal','KpiRbacSub','KpiExpStorageVal','KpiExpStorageSub','MainTabs','PnlSeverityBars',
    'PnlAuditorBars','GridOverviewSubs','GridModules','ChkUpdateAz','BtnCheckUpdates','BtnInstallCoreAz','BtnInstallSelectedAz','BtnRefreshModules','GridTopFindings',
    'CmbFindSeverity','CmbFindAuditor','CmbFindSub','TxtFindSearch','ChkShowSuppressed','TxtFindCount','GridFindings','ColFindingsCost','TxtDetailHeader','TxtDetailBody',
    'TxtDetailRec','BtnCopyResourceId','BtnCopyRec','CmbUnusedType','CmbUnusedSub','TxtUnusedSearch','TxtUnusedSummary',
    'GridUnused','ColUnusedCost','CmbVmPower','CmbVmOs','CmbVmSub','TxtVmSearch','TxtVmSummary','GridVms','CmbRbacRisk',
    'CmbRbacType','CmbRbacSub','TxtRbacSearch','TxtRbacSummary','GridRbac','CmbPubSub','TxtPubSearch','GridPublicIps',
    'GridNsgRules','CmbSaRisk','CmbSaSub','TxtSaSearch','TxtSaSummary','GridStorage','CmbLogLevel',
    'BtnCopyLog','BtnOpenReports','TxtActivityLog','TxtElapsed','PrgAudit','TxtStatus'
)

# Parse XAML
$xmlDoc = New-Object System.Xml.XmlDocument
$xmlDoc.LoadXml($script:XamlString)
$xmlReader = New-Object System.Xml.XmlNodeReader $xmlDoc
$script:Window = [System.Windows.Markup.XamlReader]::Load($xmlReader)

$script:UI = @{}
foreach ($ctrlName in $script:ExpectedControls) {
    $ctrl = $script:Window.FindName($ctrlName)
    if ($null -eq $ctrl) {
        throw ('XAML control missing: {0}' -f $ctrlName)
    }
    $script:UI[$ctrlName] = $ctrl
}

# ===================================================================================================
# WORKER RUNSPACE SETUP & FUNCTION INJECTION
# ===================================================================================================
$script:WorkerFunctionNames = @(
    'ConvertTo-AuditHtmlSafe',
    'ConvertTo-AuditSafeCsvCell',
    'Export-AuditSafeCsv',
    'Get-AuditErrorText',
    'Write-AuditLog',
    'Set-AuditProgress',
    'Test-AuditCancelled',
    'Get-SubscriptionIdFromId',
    'Get-ResourceGroupFromId',
    'Get-ResourceNameFromId',
    'Get-RbacScopeLevel',
    'ConvertTo-AuditPortRanges',
    'Test-AuditSourceIsInternet',
    'Get-EstimatedDiskMonthlyCost',
    'Get-AuditSeverityRank',
    'New-AuditFinding',
    'Get-DetectedCurrencyCode',
    'Resolve-AuditCurrencyInfo',
    'Convert-AuditCurrencyFromUsd',
    'Format-AuditMoney',
    'Get-AzurePortalUrl',
    'Get-AzureRetailDiskRates',
    'New-AuditMaskedModel',
    'Import-AuditExceptions',
    'Apply-AuditExceptions',
    'Get-AuditPostureScore',
    'Get-AuditModuleStatus',
    'Get-AuditModuleUpdates',
    'Install-AuditAzModules',
    'Invoke-UnusedResourceEvaluation',
    'Invoke-VmHygieneEvaluation',
    'Invoke-RbacEvaluation',
    'Invoke-PublicExposureEvaluation',
    'Invoke-StorageSecurityEvaluation',
    'New-AzureAuditDemoDataset',
    'Invoke-AzureLiveAudit'
)

$script:Sync = [hashtable]::Synchronized(@{
    LogQueue        = New-Object 'System.Collections.Concurrent.ConcurrentQueue[object]'
    ProgressPct     = 0
    ProgressStatus  = ''
    CancelRequested = $false
    IsBusy          = $false
    LastError       = $null
    Result          = $null
    LogFilePath     = ''
})

$iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
$script:Runspace = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace($iss)
$script:Runspace.ApartmentState = 'MTA'
$script:Runspace.ThreadOptions  = 'ReuseThread'
$script:Runspace.Open()
$script:Runspace.SessionStateProxy.SetVariable('Sync', $script:Sync)
$script:Runspace.SessionStateProxy.SetVariable('PrivilegedRbacRoles', $script:PrivilegedRbacRoles)
$script:Runspace.SessionStateProxy.SetVariable('SensitivePorts', $script:SensitivePorts)
$script:Runspace.SessionStateProxy.SetVariable('DiskCostPerGbMonth', $script:DiskCostPerGbMonth)
$script:Runspace.SessionStateProxy.SetVariable('CurrencyCatalog', $script:CurrencyCatalog)
$script:Runspace.SessionStateProxy.SetVariable('RequiredFinOpsTags', $script:RequiredFinOpsTags)
$script:Runspace.SessionStateProxy.SetVariable('ToolVersion', $script:ToolVersion)

$injectPS = [powershell]::Create()
$injectPS.Runspace = $script:Runspace
foreach ($fnName in $script:WorkerFunctionNames) {
    $fnItem = Get-Item -Path ('Function:\' + $fnName) -ErrorAction Stop
    $null = $injectPS.AddScript(('function {0} {{ {1} }}' -f $fnItem.Name, $fnItem.Definition))
}
$null = $injectPS.Invoke()
$injectErr = @($injectPS.Streams.Error)
$injectPS.Dispose()
if ($injectErr.Count -gt 0) {
    throw ('Worker runspace function injection failed: {0}' -f $injectErr[0].Exception.Message)
}

# ===================================================================================================
# VALIDATE-ONLY MODE (Headless CI / Verification)
# ===================================================================================================
if ($ValidateOnly) {
    $verifyPS = [powershell]::Create()
    $verifyPS.Runspace = $script:Runspace
    $null = $verifyPS.AddScript('param($names) $m=@(); foreach($n in $names){ if(-not (Get-Command $n -CommandType Function -ErrorAction SilentlyContinue)){ $m+=$n } }; $m')
    $null = $verifyPS.AddArgument($script:WorkerFunctionNames)
    $missing = @($verifyPS.Invoke())
    $verifyPS.Dispose()
    if ($missing.Count -gt 0) {
        $script:Runspace.Close(); $script:Runspace.Dispose()
        throw ('Missing injected worker functions: {0}' -f ($missing -join ', '))
    }

    # Security encoder checks
    $csvInj = ConvertTo-AuditSafeCsvCell -Value '=HYPERLINK("http://evil")'
    if ($csvInj -notlike "'=*") { throw 'CSV formula-injection neutralization self-test failed.' }
    $csvNeg = ConvertTo-AuditSafeCsvCell -Value '-12.34'
    if ($csvNeg -ne '-12.34') { throw 'Negative number CSV preservation failed.' }
    $htmlEsc = ConvertTo-AuditHtmlSafe -Text '<script>alert(1)</script>'
    if ($htmlEsc -like '*<script>*') { throw 'HTML encoding self-test failed.' }

    # Port-range expansion check
    $ranges = @(ConvertTo-AuditPortRanges -SingleRange '3380-3395' -MultiRanges $null)
    if ($ranges.Count -ne 1 -or $ranges[0].Start -ne 3380 -or $ranges[0].End -ne 3395) {
        throw 'Port range parser self-test failed.'
    }

    # End-to-end demo dataset + HTML + Remediation validation
    $demo = New-AzureAuditDemoDataset -SnapshotAgeDays 90
    if ($demo.Findings.Count -lt 20 -or $demo.UnusedResources.Count -lt 5 -or $demo.VmInventory.Count -lt 5 -or $demo.RbacAssignments.Count -lt 5 -or $demo.RiskyNsgRules.Count -lt 3 -or $demo.StorageAccounts.Count -lt 2) {
        throw 'Demo dataset validation produced incomplete auditor output.'
    }
    $html = New-AzureAuditHtmlReport -Model $demo
    if ($html -notlike '*DEMO DATA*' -or $html -notlike '*Azure Infrastructure Audit*') {
        throw 'HTML report validation failed.'
    }
    $mdEsc = ConvertTo-AuditMarkdownCell -Value "a|b`n<script>"
    if ($mdEsc -ne 'a\|b &lt;script&gt;') { throw 'Markdown table cell escaping self-test failed.' }
    $md = New-AzureAuditMarkdownReport -Model $demo -CurrencyInfo (Resolve-AuditCurrencyInfo -Code 'GBP')
    if ($md -notlike '*DEMO DATA*' -or $md -notlike '*## Executive Summary*' -or $md -notlike '*## Storage Account Security Matrix*' -or $md -notlike '*£*') {
        throw 'Markdown report validation failed.'
    }
    $portalUrl = Get-AzurePortalUrl -ResourceId '/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg1' -TenantId '22222222-2222-2222-2222-222222222222'
    if ($portalUrl -notlike 'https://portal.azure.com/#@*') { throw 'Portal URL helper self-test failed.' }
    $convGbp = Convert-AuditCurrencyFromUsd -UsdAmount 100 -Rate 0.79 -CurrencyCode 'GBP'
    if ($convGbp -ne 79) { throw 'Currency conversion self-test failed.' }
    $exTest = Apply-AuditExceptions -Findings @($demo.Findings[0]) -Exceptions @([PSCustomObject]@{ FindingId = $demo.Findings[0].FindingId; ResourceId = ''; ResourceName = ''; Category = ''; Reason = 'Approved test'; Owner = 'SecOps'; ExpiresOn = '2099-12-31' })
    if ($exTest.SuppressedCount -ne 1) { throw 'Exceptions suppression self-test failed.' }
    $demo.Findings[0].Suppressed = $false
    $demo.Findings[0].SuppressionReason = ''
    $masked = New-AuditMaskedModel -Model $demo
    if (-not $masked.IsMasked -or $masked.TenantId -eq $demo.TenantId -or $masked.RbacAssignments[0].PrincipalName -eq $demo.RbacAssignments[0].PrincipalName) {
        throw 'PII masking self-test failed.'
    }
    $maskedHtml = New-AzureAuditHtmlReport -Model $masked
    if ($maskedHtml -notlike '*PII MASKED*') { throw 'Masked HTML banner self-test failed.' }
    $rem = New-AzureAuditRemediationScript -Model $demo
    if ($rem -notlike '*DRY-RUN ONLY*' -or $rem -notlike '*SupportsShouldProcess*') {
        throw 'Remediation script validation failed.'
    }

    $script:Runspace.Close(); $script:Runspace.Dispose()
    Write-Output ('VALIDATE_OK Version={0} Controls={1} WorkerFunctions={2} DemoFindings={3} PostureScore={4}' -f `
        $script:ToolVersion, $script:ExpectedControls.Count, $script:WorkerFunctionNames.Count, $demo.Findings.Count, $demo.Posture.Score)
    exit 0
}

# ===================================================================================================
# UI STATE, HELPERS, FILTERING & BINDING
# ===================================================================================================
$script:AuditModel = $null
$script:AllLogEntries = New-Object System.Collections.Generic.List[object]
$script:AvailableSubscriptions = New-Object System.Collections.Generic.List[object]
$script:IsConnected = $false
$script:IsDemoSession = $false
$script:CurrentOperator = ''
$script:WorkerPS = $null
$script:WorkerAsync = $null
$script:AuditStopwatch = [System.Diagnostics.Stopwatch]::new()

function Get-SelectedCurrencyInfo {
    $sel = $script:UI.CmbCurrency.SelectedItem
    $base = if ($sel -and $sel.Tag) {
        Resolve-AuditCurrencyInfo -Code ([string]$sel.Tag)
    } else {
        Resolve-AuditCurrencyInfo
    }
    $fxRate = [double]$base.Rate
    if ($script:UI.TxtFxRate -and -not [string]::IsNullOrWhiteSpace($script:UI.TxtFxRate.Text)) {
        $parsed = 0.0
        $ok = [double]::TryParse($script:UI.TxtFxRate.Text.Trim(), [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$parsed)
        if ($ok -and $parsed -ge 0.0001 -and $parsed -le 10000 -and -not [double]::IsNaN($parsed) -and -not [double]::IsInfinity($parsed)) {
            $fxRate = [Math]::Round($parsed, 6)
        }
    }
    return @{ Code = [string]$base.Code; Symbol = [string]$base.Symbol; Rate = $fxRate; Label = [string]$base.Label }
}

function Get-ExportModel {
    if (-not $script:AuditModel) { return $null }
    if ($script:UI.ChkMaskPii.IsChecked) {
        return (New-AuditMaskedModel -Model $script:AuditModel)
    }
    return $script:AuditModel
}

function Initialize-CurrencyComboBox {
    param(
        [string]$PreferredCode = '',
        [double]$PreferredFxOverride = 0.0
    )
    $targetCode = if (-not [string]::IsNullOrWhiteSpace($PreferredCode)) { $PreferredCode.Trim().ToUpperInvariant() } else { Get-DetectedCurrencyCode }
    if (-not $script:CurrencyCatalog.Contains($targetCode)) { $targetCode = 'USD' }
    $script:SuppressCurrencyEvents = $true
    try {
        $script:UI.CmbCurrency.Items.Clear()
        $selIdx = 0; $i = 0
        foreach ($k in $script:CurrencyCatalog.Keys) {
            $info = $script:CurrencyCatalog[$k]
            $item = New-Object System.Windows.Controls.ComboBoxItem
            $item.Content = $info.Label
            $item.Tag = $info.Code
            $null = $script:UI.CmbCurrency.Items.Add($item)
            if ($info.Code -eq $targetCode) { $selIdx = $i }
            $i++
        }
        $script:UI.CmbCurrency.SelectedIndex = $selIdx
        $rateVal = if ($PreferredFxOverride -ge 0.0001 -and $PreferredFxOverride -le 10000) { $PreferredFxOverride } else { [double]$script:CurrencyCatalog[$targetCode].Rate }
        $script:UI.TxtFxRate.Text = $rateVal.ToString('0.####', [System.Globalization.CultureInfo]::InvariantCulture)
    } finally {
        $script:SuppressCurrencyEvents = $false
    }
}

function Save-CurrentPreferences {
    $snapDays = 90
    [void][int]::TryParse($script:UI.TxtSnapshotDays.Text, [ref]$snapDays)
    $snapDays = [Math]::Max(7, [Math]::Min(730, $snapDays))
    $script:UI.TxtSnapshotDays.Text = [string]$snapDays
    $cur = Get-SelectedCurrencyInfo
    $presetRate = [double]$script:CurrencyCatalog[$cur.Code].Rate
    $fxToSave = if ([Math]::Abs([double]$cur.Rate - $presetRate) -gt 0.0001) { [double]$cur.Rate } else { 0.0 }
    Save-AuditSettings -Settings @{
        OutputDirectory   = $script:UI.TxtOutputDir.Text.Trim()
        SnapshotAgeDays   = $snapDays
        CurrencyCode      = [string]$cur.Code
        FxRateOverride    = $fxToSave
        UseLivePricing    = [bool]$script:UI.ChkLivePricing.IsChecked
        MaskPii           = [bool]$script:UI.ChkMaskPii.IsChecked
        ExceptionsFile    = $script:UI.TxtExceptionsFile.Text.Trim()
        RunUnused         = [bool]$script:UI.ChkUnused.IsChecked
        RunVmInventory    = [bool]$script:UI.ChkVmInventory.IsChecked
        RunRbac           = [bool]$script:UI.ChkRbac.IsChecked
        RunPublicExposure = [bool]$script:UI.ChkPublicExposure.IsChecked
        RunStorage        = [bool]$script:UI.ChkStorage.IsChecked
    }
}

function Get-ComboSelectedText {
    param($Combo, [string]$Default = 'All')
    if ($Combo -and $Combo.SelectedItem) {
        if ($Combo.SelectedItem -is [System.Windows.Controls.ComboBoxItem]) {
            return [string]$Combo.SelectedItem.Content
        }
        return [string]$Combo.SelectedItem
    }
    return $Default
}

function Set-SubscriptionFilterCombos {
    param([object[]]$Subscriptions)
    $names = @('All') + @($Subscriptions | ForEach-Object { [string]$_.Name } | Sort-Object -Unique)
    foreach ($cmb in @($script:UI.CmbFindSub, $script:UI.CmbUnusedSub, $script:UI.CmbVmSub, $script:UI.CmbRbacSub, $script:UI.CmbPubSub, $script:UI.CmbSaSub)) {
        $prev = Get-ComboSelectedText -Combo $cmb -Default 'All'
        $cmb.Items.Clear()
        $selIdx = 0; $i = 0
        foreach ($n in $names) {
            $ci = New-Object System.Windows.Controls.ComboBoxItem
            $ci.Content = $n
            $null = $cmb.Items.Add($ci)
            if ($n -eq $prev) { $selIdx = $i }
            $i++
        }
        $cmb.SelectedIndex = $selIdx
    }
}

function Update-ModelCurrencyDisplay {
    param([Parameter(Mandatory)]$Model)
    $cur = Get-SelectedCurrencyInfo
    $script:UI.ColFindingsCost.Header = ('Est ({0})/mo' -f $cur.Code)
    $script:UI.ColUnusedCost.Header   = ('Est ({0})/mo' -f $cur.Code)
    foreach ($f in @($Model.Findings)) {
        $disp = if ([double]$f.EstMonthlyCost -gt 0) {
            Format-AuditMoney -Amount (Convert-AuditCurrencyFromUsd -UsdAmount ([double]$f.EstMonthlyCost) -Rate ([double]$cur.Rate) -CurrencyCode $cur.Code) -Symbol $cur.Symbol -CurrencyCode $cur.Code
        } else { '' }
        if ($f.PSObject.Properties['EstCostDisplay']) { $f.EstCostDisplay = $disp }
        else { $f | Add-Member -NotePropertyName 'EstCostDisplay' -NotePropertyValue $disp -Force }
    }
    foreach ($u in @($Model.UnusedResources)) {
        $disp = Format-AuditMoney -Amount (Convert-AuditCurrencyFromUsd -UsdAmount ([double]$u.EstMonthlyCost) -Rate ([double]$cur.Rate) -CurrencyCode $cur.Code) -Symbol $cur.Symbol -CurrencyCode $cur.Code
        if ($u.PSObject.Properties['EstCostDisplay']) { $u.EstCostDisplay = $disp }
        else { $u | Add-Member -NotePropertyName 'EstCostDisplay' -NotePropertyValue $disp -Force }
    }
    $wasteLocal = Convert-AuditCurrencyFromUsd -UsdAmount ([double]$Model.TotalMonthlyWaste) -Rate ([double]$cur.Rate) -CurrencyCode $cur.Code
    $script:UI.KpiUnusedSub.Text = ('Est. {0}/mo waste' -f (Format-AuditMoney -Amount $wasteLocal -Symbol $cur.Symbol -CurrencyCode $cur.Code))
}

function Attach-GridContextMenu {
    param(
        [Parameter(Mandatory)][System.Windows.Controls.DataGrid]$Grid,
        [string]$IdProp = 'ResourceId',
        [string]$NameProp = 'ResourceName',
        [string]$RecProp = 'Recommendation'
    )
    $cm = New-Object System.Windows.Controls.ContextMenu

    $miPortal = New-Object System.Windows.Controls.MenuItem
    $miPortal.Header = 'Open in Azure Portal'
    $miPortal.Tag = @{ Grid = $Grid; IdProp = $IdProp }
    $miPortal.Add_Click({
        $tag = $this.Tag; $sel = $tag.Grid.SelectedItem
        if (-not $sel) { return }
        $rid = if ($sel.PSObject.Properties[$tag.IdProp]) { [string]$sel.($tag.IdProp) } else { '' }
        $tid = if ($script:AuditModel) { [string]$script:AuditModel.TenantId } else { '' }
        $url = Get-AzurePortalUrl -ResourceId $rid -TenantId $tid
        if ($url) {
            Start-Process -FilePath $url | Out-Null
            Add-UiLog -Level 'INFO' -Category 'Portal' -Message ('Opened Azure Portal for {0}' -f $rid)
        }
    })

    $miId = New-Object System.Windows.Controls.MenuItem
    $miId.Header = 'Copy Resource ID'
    $miId.Tag = @{ Grid = $Grid; Prop = $IdProp }
    $miId.Add_Click({
        $tag = $this.Tag; $sel = $tag.Grid.SelectedItem
        if ($sel -and $sel.PSObject.Properties[$tag.Prop] -and $sel.($tag.Prop)) {
            [System.Windows.Clipboard]::SetText([string]$sel.($tag.Prop))
        }
    })

    $miName = New-Object System.Windows.Controls.MenuItem
    $miName.Header = 'Copy Resource Name'
    $miName.Tag = @{ Grid = $Grid; Prop = $NameProp }
    $miName.Add_Click({
        $tag = $this.Tag; $sel = $tag.Grid.SelectedItem
        if ($sel -and $sel.PSObject.Properties[$tag.Prop] -and $sel.($tag.Prop)) {
            [System.Windows.Clipboard]::SetText([string]$sel.($tag.Prop))
        }
    })

    $miRec = New-Object System.Windows.Controls.MenuItem
    $miRec.Header = 'Copy Remediation'
    $miRec.Tag = @{ Grid = $Grid; Prop = $RecProp }
    $miRec.Add_Click({
        $tag = $this.Tag; $sel = $tag.Grid.SelectedItem
        if ($sel -and $sel.PSObject.Properties[$tag.Prop] -and $sel.($tag.Prop)) {
            [System.Windows.Clipboard]::SetText([string]$sel.($tag.Prop))
        }
    })

    $null = $cm.Items.Add($miPortal)
    $null = $cm.Items.Add((New-Object System.Windows.Controls.Separator))
    $null = $cm.Items.Add($miId)
    $null = $cm.Items.Add($miName)
    if ($RecProp) { $null = $cm.Items.Add($miRec) }
    $Grid.ContextMenu = $cm
}

function Add-UiLog {
    param([string]$Level = 'INFO', [string]$Category = 'UI', [string]$Message)
    $ts = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $entry = [PSCustomObject]@{
        Timestamp = $ts; Level = $Level; Category = $Category; Message = $Message
        Line = ('[{0}] [{1,-7}] [{2}] {3}' -f $ts, $Level, $Category, $Message)
    }
    $script:AllLogEntries.Add($entry)
    Update-LogView
    if ($script:Sync.LogFilePath) {
        try {
            $dir = Split-Path -Path $script:Sync.LogFilePath -Parent
            if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -Path $dir -ItemType Directory -Force | Out-Null }
            Add-Content -LiteralPath $script:Sync.LogFilePath -Value $entry.Line -Encoding UTF8 -ErrorAction SilentlyContinue
        } catch { }
    }
}

function Update-LogView {
    $filter = if ($script:UI.CmbLogLevel.SelectedItem) { [string]$script:UI.CmbLogLevel.SelectedItem.Content } else { 'ALL' }
    $sb = New-Object System.Text.StringBuilder
    foreach ($e in $script:AllLogEntries) {
        if ($filter -eq 'ALL' -or $e.Level -eq $filter) {
            $null = $sb.AppendLine($e.Line)
        }
    }
    $script:UI.TxtActivityLog.Text = $sb.ToString()
    $script:UI.TxtActivityLog.ScrollToEnd()
}

function Get-SelectedSubscriptionItems {
    $selected = New-Object System.Collections.Generic.List[object]
    foreach ($cb in $script:UI.LstSubscriptions.Items) {
        if ($cb -is [System.Windows.Controls.CheckBox] -and $cb.IsChecked -and $cb.Tag) {
            $selected.Add($cb.Tag)
        }
    }
    return $selected.ToArray()
}

function Update-SubscriptionButtonText {
    $sel = @(Get-SelectedSubscriptionItems).Count
    $tot = $script:UI.LstSubscriptions.Items.Count
    $script:UI.BtnSubscriptions.Content = ('Subscriptions ({0}/{1})' -f $sel, $tot)
    $script:UI.BtnRunAudit.IsEnabled = (($script:IsConnected -or $script:IsDemoSession) -and ($sel -gt 0 -or $script:IsDemoSession) -and (-not $script:Sync.IsBusy))
}

function Add-BarRowToPanel {
    param(
        [System.Windows.Controls.StackPanel]$Panel,
        [string]$Label,
        [int]$Count,
        [int]$MaxValue,
        [string]$ColorHex
    )
    $grid = New-Object System.Windows.Controls.Grid
    $grid.Margin = New-Object System.Windows.Thickness(0, 0, 0, 7)
    $c0 = New-Object System.Windows.Controls.ColumnDefinition; $c0.Width = New-Object System.Windows.GridLength(175)
    $c1 = New-Object System.Windows.Controls.ColumnDefinition; $c1.Width = New-Object System.Windows.GridLength(1, [System.Windows.GridUnitType]::Star)
    $c2 = New-Object System.Windows.Controls.ColumnDefinition; $c2.Width = New-Object System.Windows.GridLength(44)
    $null = $grid.ColumnDefinitions.Add($c0); $null = $grid.ColumnDefinitions.Add($c1); $null = $grid.ColumnDefinitions.Add($c2)

    $lbl = New-Object System.Windows.Controls.TextBlock
    $lbl.Text = $Label; $lbl.FontSize = 12; $lbl.Foreground = [System.Windows.Media.BrushConverter]::new().ConvertFromString('#334155')
    $lbl.VerticalAlignment = 'Center'
    [System.Windows.Controls.Grid]::SetColumn($lbl, 0)

    $track = New-Object System.Windows.Controls.Border
    $track.Height = 14; $track.CornerRadius = New-Object System.Windows.CornerRadius(7)
    $track.Background = [System.Windows.Media.BrushConverter]::new().ConvertFromString('#E8EDF3')
    $track.VerticalAlignment = 'Center'
    $track.Margin = New-Object System.Windows.Thickness(8, 0, 8, 0)
    $barGrid = New-Object System.Windows.Controls.Grid
    $pct = if ($MaxValue -gt 0) { [Math]::Max(0, [Math]::Min(100, ($Count / $MaxValue) * 100.0)) } else { 0 }
    $bc0 = New-Object System.Windows.Controls.ColumnDefinition; $bc0.Width = New-Object System.Windows.GridLength($pct, [System.Windows.GridUnitType]::Star)
    $bc1 = New-Object System.Windows.Controls.ColumnDefinition; $bc1.Width = New-Object System.Windows.GridLength([Math]::Max(0.01, 100 - $pct), [System.Windows.GridUnitType]::Star)
    $null = $barGrid.ColumnDefinitions.Add($bc0); $null = $barGrid.ColumnDefinitions.Add($bc1)
    if ($Count -gt 0) {
        $fill = New-Object System.Windows.Controls.Border
        $fill.CornerRadius = New-Object System.Windows.CornerRadius(7)
        $fill.Background = [System.Windows.Media.BrushConverter]::new().ConvertFromString($ColorHex)
        [System.Windows.Controls.Grid]::SetColumn($fill, 0)
        $null = $barGrid.Children.Add($fill)
    }
    $track.Child = $barGrid
    [System.Windows.Controls.Grid]::SetColumn($track, 1)

    $val = New-Object System.Windows.Controls.TextBlock
    $val.Text = [string]$Count; $val.FontSize = 12; $val.FontWeight = 'Bold'
    $val.HorizontalAlignment = 'Right'; $val.VerticalAlignment = 'Center'
    $val.Foreground = [System.Windows.Media.BrushConverter]::new().ConvertFromString('#0B1F3A')
    [System.Windows.Controls.Grid]::SetColumn($val, 2)

    $null = $grid.Children.Add($lbl); $null = $grid.Children.Add($track); $null = $grid.Children.Add($val)
    $null = $Panel.Children.Add($grid)
}

function Apply-FindingsFilter {
    if (-not $script:AuditModel) { $script:UI.GridFindings.ItemsSource = $null; return }
    $sev     = Get-ComboSelectedText -Combo $script:UI.CmbFindSeverity
    $aud     = Get-ComboSelectedText -Combo $script:UI.CmbFindAuditor
    $sub     = Get-ComboSelectedText -Combo $script:UI.CmbFindSub
    $showSup = [bool]$script:UI.ChkShowSuppressed.IsChecked
    $q       = $script:UI.TxtFindSearch.Text.Trim()
    $rows = @($script:AuditModel.Findings | Where-Object {
        ($showSup -or -not $_.Suppressed) -and
        ($sev -eq 'All' -or $_.Severity -eq $sev) -and
        ($aud -eq 'All' -or $_.Auditor -eq $aud) -and
        ($sub -eq 'All' -or $_.SubscriptionName -eq $sub) -and
        (-not $q -or $_.ResourceName -like "*$q*" -or $_.Issue -like "*$q*" -or $_.SubscriptionName -like "*$q*" -or $_.Category -like "*$q*" -or $_.FindingId -like "*$q*")
    })
    $script:UI.GridFindings.ItemsSource = $rows
    $supCnt = if ($script:AuditModel.Posture.PSObject.Properties['Suppressed']) { [int]$script:AuditModel.Posture.Suppressed } else { 0 }
    $script:UI.TxtFindCount.Text = ('Showing {0} of {1}{2}' -f $rows.Count, @($script:AuditModel.Findings).Count, $(if ($supCnt -gt 0) { " ($supCnt suppressed)" } else { '' }))
}

function Apply-UnusedFilter {
    if (-not $script:AuditModel) { $script:UI.GridUnused.ItemsSource = $null; return }
    $t   = Get-ComboSelectedText -Combo $script:UI.CmbUnusedType
    $sub = Get-ComboSelectedText -Combo $script:UI.CmbUnusedSub
    $q   = $script:UI.TxtUnusedSearch.Text.Trim()
    $rows = @($script:AuditModel.UnusedResources | Where-Object {
        ($t -eq 'All' -or $_.ResourceType -eq $t) -and
        ($sub -eq 'All' -or $_.SubscriptionName -eq $sub) -and
        (-not $q -or $_.ResourceName -like "*$q*" -or $_.ResourceGroup -like "*$q*" -or $_.SubscriptionName -like "*$q*" -or $_.Details -like "*$q*")
    })
    $cur = Get-SelectedCurrencyInfo
    $sumUsd = [double](($rows | Measure-Object -Property EstMonthlyCost -Sum).Sum)
    $sumLocal = Convert-AuditCurrencyFromUsd -UsdAmount $sumUsd -Rate ([double]$cur.Rate) -CurrencyCode $cur.Code
    $script:UI.GridUnused.ItemsSource = $rows
    $script:UI.TxtUnusedSummary.Text = ('{0} item(s) | Est. {1}/mo' -f $rows.Count, (Format-AuditMoney -Amount $sumLocal -Symbol $cur.Symbol -CurrencyCode $cur.Code))
}

function Apply-VmFilter {
    if (-not $script:AuditModel) { $script:UI.GridVms.ItemsSource = $null; return }
    $ps  = Get-ComboSelectedText -Combo $script:UI.CmbVmPower
    $os  = Get-ComboSelectedText -Combo $script:UI.CmbVmOs
    $sub = Get-ComboSelectedText -Combo $script:UI.CmbVmSub
    $q   = $script:UI.TxtVmSearch.Text.Trim()
    $rows = @($script:AuditModel.VmInventory | Where-Object {
        ($ps -eq 'All' -or $_.PowerState -eq $ps) -and
        ($os -eq 'All' -or $_.OsType -eq $os) -and
        ($sub -eq 'All' -or $_.SubscriptionName -eq $sub) -and
        (-not $q -or $_.VmName -like "*$q*" -or $_.VmSize -like "*$q*" -or $_.ResourceGroup -like "*$q*" -or $_.PrivateIps -like "*$q*" -or $_.PublicIps -like "*$q*")
    })
    $script:UI.GridVms.ItemsSource = $rows
    $script:UI.TxtVmSummary.Text = ('Showing {0} of {1} VMs' -f $rows.Count, @($script:AuditModel.VmInventory).Count)
}

function Apply-RbacFilter {
    if (-not $script:AuditModel) { $script:UI.GridRbac.ItemsSource = $null; return }
    $rl  = Get-ComboSelectedText -Combo $script:UI.CmbRbacRisk
    $ot  = Get-ComboSelectedText -Combo $script:UI.CmbRbacType
    $sub = Get-ComboSelectedText -Combo $script:UI.CmbRbacSub
    $q   = $script:UI.TxtRbacSearch.Text.Trim()
    $rows = @($script:AuditModel.RbacAssignments | Where-Object {
        ($rl -eq 'All' -or $_.RiskLevel -eq $rl) -and
        ($ot -eq 'All' -or $_.ObjectType -eq $ot) -and
        ($sub -eq 'All' -or $_.SubscriptionName -eq $sub) -and
        (-not $q -or $_.PrincipalName -like "*$q*" -or $_.RoleName -like "*$q*" -or $_.Scope -like "*$q*" -or $_.Flags -like "*$q*")
    })
    $script:UI.GridRbac.ItemsSource = $rows
    $script:UI.TxtRbacSummary.Text = ('Showing {0} of {1} assignments' -f $rows.Count, @($script:AuditModel.RbacAssignments).Count)
}

function Apply-PublicExposureFilter {
    if (-not $script:AuditModel) { $script:UI.GridPublicIps.ItemsSource = $null; $script:UI.GridNsgRules.ItemsSource = $null; return }
    $sub = Get-ComboSelectedText -Combo $script:UI.CmbPubSub
    $q   = $script:UI.TxtPubSearch.Text.Trim()
    $pips = @($script:AuditModel.PublicIps | Where-Object {
        ($sub -eq 'All' -or $_.SubscriptionName -eq $sub) -and
        (-not $q -or $_.Name -like "*$q*" -or $_.IpAddress -like "*$q*" -or $_.AssociatedTo -like "*$q*" -or $_.ResourceGroup -like "*$q*")
    })
    $rules = @($script:AuditModel.RiskyNsgRules | Where-Object {
        ($sub -eq 'All' -or $_.SubscriptionName -eq $sub) -and
        (-not $q -or $_.NsgName -like "*$q*" -or $_.RuleName -like "*$q*" -or $_.ExposedServices -like "*$q*" -or $_.DestinationPorts -like "*$q*")
    })
    $script:UI.GridPublicIps.ItemsSource = $pips
    $script:UI.GridNsgRules.ItemsSource = $rules
}

function Apply-StorageFilter {
    if (-not $script:AuditModel) { $script:UI.GridStorage.ItemsSource = $null; return }
    $rl  = Get-ComboSelectedText -Combo $script:UI.CmbSaRisk
    $sub = Get-ComboSelectedText -Combo $script:UI.CmbSaSub
    $q   = $script:UI.TxtSaSearch.Text.Trim()
    $rows = @($script:AuditModel.StorageAccounts | Where-Object {
        ($rl -eq 'All' -or $_.RiskLevel -eq $rl) -and
        ($sub -eq 'All' -or $_.SubscriptionName -eq $sub) -and
        (-not $q -or $_.StorageAccountName -like "*$q*" -or $_.ResourceGroup -like "*$q*" -or $_.FindingsSummary -like "*$q*")
    })
    $script:UI.GridStorage.ItemsSource = $rows
    $script:UI.TxtSaSummary.Text = ('Showing {0} of {1} storage accounts' -f $rows.Count, @($script:AuditModel.StorageAccounts).Count)
}

function Update-DashboardFromModel {
    param([Parameter(Mandatory)]$Model)
    $script:AuditModel = $Model
    $p = $Model.Posture

    $script:UI.BdrDemoBanner.Visibility = if ($Model.IsDemo) { 'Visible' } else { 'Collapsed' }

    # KPI Cards
    $scoreColorHex = if ($p.Score -ge 85) { '#0E7A0D' } elseif ($p.Score -ge 70) { '#9A6700' } elseif ($p.Score -ge 55) { '#CA5010' } else { '#C50F1F' }
    $bc = [System.Windows.Media.BrushConverter]::new()
    $script:UI.CardScore.BorderBrush = $bc.ConvertFromString($scoreColorHex)
    $script:UI.KpiScoreVal.Foreground = $bc.ConvertFromString($scoreColorHex)
    $script:UI.KpiScoreVal.Text = ('{0} ({1})' -f $p.Score, $p.Grade)
    $script:UI.KpiScoreSub.Text = ('{0} sub(s) audited' -f @($Model.Subscriptions).Count)

    $script:UI.KpiFindingsVal.Text = [string]$p.Total
    $script:UI.KpiFindingsSub.Text = ('{0} Critical • {1} High' -f $p.Critical, $p.High)

    $script:UI.KpiUnusedVal.Text = [string]@($Model.UnusedResources).Count
    Update-ModelCurrencyDisplay -Model $Model
    Set-SubscriptionFilterCombos -Subscriptions @($Model.Subscriptions)

    $vmRun = @($Model.VmInventory | Where-Object { $_.PowerState -eq 'running' }).Count
    $vmDea = @($Model.VmInventory | Where-Object { $_.PowerState -eq 'deallocated' }).Count
    $script:UI.KpiVmVal.Text = [string]@($Model.VmInventory).Count
    $script:UI.KpiVmSub.Text = ('{0} running • {1} dealloc.' -f $vmRun, $vmDea)

    $privRbac = @($Model.RbacAssignments | Where-Object { $_.RiskLevel -in @('Critical', 'High') }).Count
    $script:UI.KpiRbacVal.Text = [string]$privRbac
    $script:UI.KpiRbacSub.Text = ('{0} total assignments' -f @($Model.RbacAssignments).Count)

    $saHigh = @($Model.StorageAccounts | Where-Object { $_.RiskLevel -in @('Critical', 'High') }).Count
    $script:UI.KpiExpStorageVal.Text = ('{0} / {1}' -f @($Model.RiskyNsgRules).Count, $saHigh)
    $script:UI.KpiExpStorageSub.Text = 'Risky NSG / High-risk SA'

    # Overview bars
    $script:UI.PnlSeverityBars.Children.Clear()
    $sevMax = [Math]::Max(1, (@($p.Critical, $p.High, $p.Medium, $p.Low, $p.Info) | Measure-Object -Maximum).Maximum)
    Add-BarRowToPanel -Panel $script:UI.PnlSeverityBars -Label 'Critical' -Count $p.Critical -MaxValue $sevMax -ColorHex '#C50F1F'
    Add-BarRowToPanel -Panel $script:UI.PnlSeverityBars -Label 'High'     -Count $p.High     -MaxValue $sevMax -ColorHex '#CA5010'
    Add-BarRowToPanel -Panel $script:UI.PnlSeverityBars -Label 'Medium'   -Count $p.Medium   -MaxValue $sevMax -ColorHex '#B47B00'
    Add-BarRowToPanel -Panel $script:UI.PnlSeverityBars -Label 'Low'      -Count $p.Low      -MaxValue $sevMax -ColorHex '#0078D4'
    Add-BarRowToPanel -Panel $script:UI.PnlSeverityBars -Label 'Info'     -Count $p.Info     -MaxValue $sevMax -ColorHex '#64748B'

    $script:UI.PnlAuditorBars.Children.Clear()
    $audNames = @('Unused Resource Detector', 'Azure VM Inventory', 'Azure RBAC Auditor', 'Public Exposure Auditor', 'Storage Security Auditor')
    $audData = @($audNames | ForEach-Object { $n = $_; [PSCustomObject]@{ Name = $n; Count = @($Model.Findings | Where-Object { $_.Auditor -eq $n }).Count } })
    $audMax = [Math]::Max(1, (($audData | Measure-Object -Property Count -Maximum).Maximum))
    foreach ($ad in $audData) {
        Add-BarRowToPanel -Panel $script:UI.PnlAuditorBars -Label $ad.Name -Count $ad.Count -MaxValue $audMax -ColorHex '#0E7A7D'
    }

    $script:UI.GridOverviewSubs.ItemsSource = @($Model.Subscriptions)
    $script:UI.GridTopFindings.ItemsSource  = @($Model.Findings | Where-Object { -not $_.Suppressed } | Select-Object -First 25)

    Apply-FindingsFilter
    Apply-UnusedFilter
    Apply-VmFilter
    Apply-RbacFilter
    Apply-PublicExposureFilter
    Apply-StorageFilter

    $script:UI.BtnExportAll.IsEnabled = $true
    $script:UI.BtnExportHtml.IsEnabled = $true
    $script:UI.BtnExportMarkdown.IsEnabled = $true
    $script:UI.BtnExportCsv.IsEnabled = $true
    $script:UI.BtnExportExcel.IsEnabled = $true
    $script:UI.BtnExportJson.IsEnabled = $true
    $script:UI.BtnExportRemediation.IsEnabled = $true
}

function Set-BusyState {
    param([bool]$Busy)
    $script:Sync.IsBusy = $Busy
    $script:UI.BtnConnectAzure.IsEnabled = (-not $Busy)
    $script:UI.BtnDemoMode.IsEnabled = (-not $Busy)
    $script:UI.BtnDisconnect.IsEnabled = (-not $Busy -and ($script:IsConnected -or $script:IsDemoSession))
    $script:UI.BtnSubscriptions.IsEnabled = (-not $Busy -and ($script:AvailableSubscriptions.Count -gt 0))
    $script:UI.BtnCheckUpdates.IsEnabled = (-not $Busy)
    $script:UI.BtnInstallCoreAz.IsEnabled = (-not $Busy)
    $script:UI.BtnInstallSelectedAz.IsEnabled = (-not $Busy)
    $script:UI.BtnRefreshModules.IsEnabled = (-not $Busy)
    $script:UI.BtnRunAudit.Visibility = if ($Busy) { 'Collapsed' } else { 'Visible' }
    $script:UI.BtnCancelAudit.Visibility = if ($Busy) { 'Visible' } else { 'Collapsed' }
    if (-not $Busy) { Update-SubscriptionButtonText }
}

function Update-ModuleReadinessUi {
    $rows = @(Get-AuditModuleStatus)
    $script:UI.GridModules.ItemsSource = $rows
    $missingCore = @($rows | Where-Object { $_.Tier -eq 'Core' -and -not $_.Installed }).Count
    $script:UI.BtnInstallCoreAz.Content = if ($missingCore -gt 0) { ('Install Core Az ({0})' -f $missingCore) } else { 'Core Az Installed' }
}

function Start-AzModuleInstallWorker {
    param(
        [Parameter(Mandatory)][string[]]$ModuleNames,
        [switch]$UpdateExisting
    )
    $targets = if ($UpdateExisting) {
        @($ModuleNames)
    } else {
        @($ModuleNames | Where-Object { -not (Get-Module -ListAvailable -Name $_ -ErrorAction SilentlyContinue) })
    }
    if ($targets.Count -eq 0) {
        [System.Windows.MessageBox]::Show('All selected Az modules are already installed. Check "Update existing" to force updates.', $script:ToolName, 'OK', 'Information') | Out-Null
        Update-ModuleReadinessUi
        return
    }

    $verbLabel = if ($UpdateExisting) { 'Install / Update' } else { 'Install' }
    $msg = "$verbLabel the following Azure PowerShell module(s) from PSGallery for the current user (-Scope CurrentUser)?`n`n" +
           ($targets -join "`n") +
           "`n`nNote: Administrator elevation is not required. Progress will appear in the status bar and Activity Log."
    $ans = [System.Windows.MessageBox]::Show($msg, 'Az PowerShell Module Manager', 'YesNo', 'Question')
    if ($ans -ne 'Yes') { return }

    $outDir = $script:UI.TxtOutputDir.Text.Trim()
    if (-not $outDir) { $outDir = Join-Path $script:ScriptRoot 'Reports'; $script:UI.TxtOutputDir.Text = $outDir }
    $script:Sync.LogFilePath = Join-Path $outDir ('Azure-InfraAuditor_{0}.log' -f (Get-Date).ToString('yyyyMMdd'))
    $script:Sync.CancelRequested = $false
    $script:Sync.LastError = $null
    $script:Sync.Result = $null
    $script:Sync.ProgressPct = 2
    $script:Sync.ProgressStatus = ('{0}ing {1} Az module(s) from PSGallery...' -f $verbLabel, $targets.Count)

    Set-BusyState -Busy $true
    $script:AuditStopwatch.Restart()
    $script:UI.PrgAudit.Value = 5
    $script:UI.TxtStatus.Text = $script:Sync.ProgressStatus
    Add-UiLog -Level 'INFO' -Category 'Modules' -Message ('Starting CurrentUser {0} for: {1}' -f $verbLabel, ($targets -join ', '))

    $script:WorkerPS = [powershell]::Create()
    $script:WorkerPS.Runspace = $script:Runspace
    $null = $script:WorkerPS.AddScript({
        param($mods, $upd)
        try {
            $res = Install-AuditAzModules -ModuleNames $mods -UpdateExisting:$upd
            Set-AuditProgress -Percent 100 -Status 'Az module operation finished.'
            $script:Sync.Result = $res
        } catch [System.OperationCanceledException] {
            $script:Sync.LastError = 'CANCELLED'
            Write-AuditLog -Level 'WARN' -Category 'Modules' -Message 'Module operation cancelled by operator.'
        } catch {
            $script:Sync.LastError = Get-AuditErrorText $_
            Write-AuditLog -Level 'ERROR' -Category 'Modules' -Message ('Module operation failed: {0}' -f $script:Sync.LastError)
        }
    }).AddArgument($targets).AddArgument([bool]$UpdateExisting)

    $script:WorkerAsync = $script:WorkerPS.BeginInvoke()
    $script:PollTimer.Start()
}

function Invoke-LoadSubscriptionsIntoUi {
    param([object[]]$Subs)
    $script:AvailableSubscriptions.Clear()
    $script:UI.LstSubscriptions.Items.Clear()
    foreach ($s in $Subs) {
        $script:AvailableSubscriptions.Add($s)
        $cb = New-Object System.Windows.Controls.CheckBox
        $cb.Content = ('{0}  ({1})' -f $s.Name, $s.Id)
        $cb.Tag = $s
        $cb.Margin = New-Object System.Windows.Thickness(2)
        $cb.FontSize = 11.5
        $preSelected = (-not $SubscriptionIds -or $SubscriptionIds.Count -eq 0 -or ($SubscriptionIds -contains $s.Id))
        $cb.IsChecked = $preSelected
        $cb.Add_Checked({ Update-SubscriptionButtonText })
        $cb.Add_Unchecked({ Update-SubscriptionButtonText })
        $null = $script:UI.LstSubscriptions.Items.Add($cb)
    }
    $script:UI.BtnSubscriptions.IsEnabled = ($script:AvailableSubscriptions.Count -gt 0)
    Update-SubscriptionButtonText
}

function Start-AuditWorker {
    param([switch]$UseDemo)
    Save-CurrentPreferences
    $outDir = $script:UI.TxtOutputDir.Text.Trim()
    if (-not $outDir) { $outDir = Join-Path $script:ScriptRoot 'Reports'; $script:UI.TxtOutputDir.Text = $outDir }
    $script:Sync.LogFilePath = Join-Path $outDir ('Azure-InfraAuditor_{0}.log' -f (Get-Date).ToString('yyyyMMdd'))
    $script:Sync.CancelRequested = $false
    $script:Sync.LastError = $null
    $script:Sync.Result = $null
    $script:Sync.ProgressPct = 2
    $script:Sync.ProgressStatus = if ($UseDemo) { 'Generating synthetic multi-subscription demo audit...' } else { 'Starting live read-only Azure audit...' }

    $snapDays = 90
    [void][int]::TryParse($script:UI.TxtSnapshotDays.Text, [ref]$snapDays)
    $snapDays = [Math]::Max(7, [Math]::Min(730, $snapDays))

    $exceptionsList = @()
    $exPath = $script:UI.TxtExceptionsFile.Text.Trim()
    if ($exPath) {
        try {
            $exceptionsList = @(Import-AuditExceptions -Path $exPath)
            Add-UiLog -Level 'INFO' -Category 'Exceptions' -Message ('Loaded {0} suppression rule(s) from {1}.' -f $exceptionsList.Count, $exPath)
        } catch {
            $errEx = Get-AuditErrorText $_
            Add-UiLog -Level 'ERROR' -Category 'Exceptions' -Message ('Failed to load exceptions file: {0}' -f $errEx)
            [System.Windows.MessageBox]::Show(('Exceptions file error: {0}' -f $errEx), $script:ToolName, 'OK', 'Error') | Out-Null
            return
        }
    }

    $opts = @{
        SnapshotAgeDays   = $snapDays
        Exceptions        = $exceptionsList
        UseLivePricing    = [bool]$script:UI.ChkLivePricing.IsChecked
        RunUnused         = [bool]$script:UI.ChkUnused.IsChecked
        RunVmInventory    = [bool]$script:UI.ChkVmInventory.IsChecked
        RunRbac           = [bool]$script:UI.ChkRbac.IsChecked
        RunPublicExposure = [bool]$script:UI.ChkPublicExposure.IsChecked
        RunStorage        = [bool]$script:UI.ChkStorage.IsChecked
    }
    $selectedSubs = @(Get-SelectedSubscriptionItems)

    if (-not $UseDemo -and $selectedSubs.Count -eq 0) {
        [System.Windows.MessageBox]::Show('Please select at least one Azure subscription to audit.', $script:ToolName, 'OK', 'Warning') | Out-Null
        return
    }

    Set-BusyState -Busy $true
    $script:AuditStopwatch.Restart()
    $script:UI.PrgAudit.Value = 5
    $script:UI.TxtStatus.Text = $script:Sync.ProgressStatus
    Add-UiLog -Level 'INFO' -Category 'Audit' -Message ('Starting {0} audit across {1} subscription(s)...' -f $(if ($UseDemo) { 'DEMO' } else { 'LIVE' }), $(if ($UseDemo) { 3 } else { $selectedSubs.Count }))

    $script:WorkerPS = [powershell]::Create()
    $script:WorkerPS.Runspace = $script:Runspace
    if ($UseDemo) {
        $null = $script:WorkerPS.AddScript({
            param($d, $ex)
            try {
                Set-AuditProgress -Percent 40 -Status 'Running all 5 auditors on synthetic Azure estate...'
                $res = New-AzureAuditDemoDataset -SnapshotAgeDays $d -Exceptions $ex
                Set-AuditProgress -Percent 100 -Status 'Demo audit complete.'
                $script:Sync.Result = $res
            } catch {
                $script:Sync.LastError = Get-AuditErrorText $_
            }
        }).AddArgument($snapDays).AddArgument($exceptionsList)
    } else {
        $null = $script:WorkerPS.AddScript({
            param($subs, $options, $op)
            try {
                $res = Invoke-AzureLiveAudit -Subscriptions $subs -Options $options -Operator $op
                Set-AuditProgress -Percent 100 -Status 'Live Azure audit complete.'
                $script:Sync.Result = $res
            } catch [System.OperationCanceledException] {
                $script:Sync.LastError = 'CANCELLED'
                Write-AuditLog -Level 'WARN' -Category 'Audit' -Message 'Audit cancelled by operator.'
            } catch {
                $script:Sync.LastError = Get-AuditErrorText $_
                Write-AuditLog -Level 'ERROR' -Category 'Audit' -Message ('Audit failed: {0}' -f $script:Sync.LastError)
            }
        }).AddArgument($selectedSubs).AddArgument($opts).AddArgument($script:CurrentOperator)
    }

    $script:WorkerAsync = $script:WorkerPS.BeginInvoke()
    $script:PollTimer.Start()
}

function Ensure-OutputDirectory {
    $dir = $script:UI.TxtOutputDir.Text.Trim()
    if (-not $dir) { $dir = Join-Path $script:ScriptRoot 'Reports'; $script:UI.TxtOutputDir.Text = $dir }
    if (-not (Test-Path -LiteralPath $dir)) {
        New-Item -Path $dir -ItemType Directory -Force -ErrorAction Stop | Out-Null
    }
    return $dir
}

# ===================================================================================================
# INITIALIZE DEFAULTS & MODULE STATUS
# ===================================================================================================
$script:UI.TxtVersionBadge.Text = 'v' + $script:ToolVersion
$script:UI.TxtOutputDir.Text = $script:OutputDir
if ($TenantId) { $script:UI.TxtTenantId.Text = $TenantId }
$script:UI.TxtSnapshotDays.Text = [string]$(if ($PSBoundParameters.ContainsKey('SnapshotAgeDays')) { $SnapshotAgeDays } else { $script:LoadedSettings.SnapshotAgeDays })
$script:UI.ChkUnused.IsChecked         = [bool]$script:LoadedSettings.RunUnused
$script:UI.ChkVmInventory.IsChecked    = [bool]$script:LoadedSettings.RunVmInventory
$script:UI.ChkRbac.IsChecked           = [bool]$script:LoadedSettings.RunRbac
$script:UI.ChkPublicExposure.IsChecked = [bool]$script:LoadedSettings.RunPublicExposure
$script:UI.ChkStorage.IsChecked        = [bool]$script:LoadedSettings.RunStorage
$script:UI.ChkLivePricing.IsChecked    = if ($UseLivePricing) { $true } else { [bool]$script:LoadedSettings.UseLivePricing }
$script:UI.ChkMaskPii.IsChecked        = if ($MaskPii) { $true } else { [bool]$script:LoadedSettings.MaskPii }
$initCur = if ($CurrencyCode) { $CurrencyCode } else { [string]$script:LoadedSettings.CurrencyCode }
$initFx  = if ($FxRateOverride -gt 0) { $FxRateOverride } else { [double]$script:LoadedSettings.FxRateOverride }
Initialize-CurrencyComboBox -PreferredCode $initCur -PreferredFxOverride $initFx
$initEx = if ($ExceptionsFile) { $ExceptionsFile } else { [string]$script:LoadedSettings.ExceptionsFile }
if ($initEx) { $script:UI.TxtExceptionsFile.Text = $initEx }
Update-ModuleReadinessUi

# Attach right-click context menus (Open in Azure Portal, Copy ID/Name/Remediation)
Attach-GridContextMenu -Grid $script:UI.GridTopFindings -IdProp 'ResourceId' -NameProp 'ResourceName' -RecProp 'Recommendation'
Attach-GridContextMenu -Grid $script:UI.GridFindings    -IdProp 'ResourceId' -NameProp 'ResourceName' -RecProp 'Recommendation'
Attach-GridContextMenu -Grid $script:UI.GridUnused      -IdProp 'ResourceId' -NameProp 'ResourceName' -RecProp 'Recommendation'
Attach-GridContextMenu -Grid $script:UI.GridVms         -IdProp 'ResourceId' -NameProp 'VmName'       -RecProp ''
Attach-GridContextMenu -Grid $script:UI.GridRbac        -IdProp 'Scope'      -NameProp 'PrincipalName' -RecProp ''
Attach-GridContextMenu -Grid $script:UI.GridPublicIps   -IdProp 'ResourceId' -NameProp 'Name'         -RecProp ''
Attach-GridContextMenu -Grid $script:UI.GridNsgRules    -IdProp 'NsgId'      -NameProp 'RuleName'     -RecProp ''
Attach-GridContextMenu -Grid $script:UI.GridStorage     -IdProp 'ResourceId' -NameProp 'StorageAccountName' -RecProp ''

$script:Sync.LogFilePath = Join-Path $script:OutputDir ('Azure-InfraAuditor_{0}.log' -f (Get-Date).ToString('yyyyMMdd'))
Add-UiLog -Level 'INFO' -Category 'Startup' -Message ('{0} v{1} initialized (Read-Only posture).' -f $script:ToolName, $script:ToolVersion)

# Background polling timer (keeps WPF UI responsive)
$script:PollTimer = New-Object System.Windows.Threading.DispatcherTimer
$script:PollTimer.Interval = [TimeSpan]::FromMilliseconds(180)
$script:PollTimer.Add_Tick({
    $logItem = $null
    while ($script:Sync.LogQueue.TryDequeue([ref]$logItem)) {
        $script:AllLogEntries.Add($logItem)
    }
    if ($script:AllLogEntries.Count -gt 0) { Update-LogView }
    $script:UI.PrgAudit.Value = $script:Sync.ProgressPct
    if ($script:Sync.ProgressStatus) { $script:UI.TxtStatus.Text = $script:Sync.ProgressStatus }
    $script:UI.TxtElapsed.Text = $script:AuditStopwatch.Elapsed.ToString('mm\:ss')

    if ($script:WorkerAsync -and $script:WorkerAsync.IsCompleted) {
        $script:PollTimer.Stop()
        $script:AuditStopwatch.Stop()
        try {
            $null = $script:WorkerPS.EndInvoke($script:WorkerAsync)
        } catch {
            $script:Sync.LastError = Get-AuditErrorText $_
        } finally {
            $script:WorkerPS.Dispose()
            $script:WorkerPS = $null
            $script:WorkerAsync = $null
        }
        Set-BusyState -Busy $false

        if ($script:Sync.LastError -eq 'CANCELLED') {
            $script:UI.TxtStatus.Text = 'Audit cancelled.'
            $script:UI.PrgAudit.Value = 0
        } elseif ($script:Sync.LastError) {
            $script:UI.TxtStatus.Text = ('Audit failed: {0}' -f $script:Sync.LastError)
            Add-UiLog -Level 'ERROR' -Category 'Audit' -Message $script:Sync.LastError
            [System.Windows.MessageBox]::Show($script:Sync.LastError, $script:ToolName, 'OK', 'Error') | Out-Null
        } elseif ($script:Sync.Result -and $script:Sync.Result.PSObject.Properties['JobType'] -and $script:Sync.Result.JobType -eq 'ModuleCheck') {
            $mc = $script:Sync.Result
            $updMap = $mc.Updates
            $outdated = 0
            $rows = @($script:UI.GridModules.ItemsSource)
            foreach ($row in $rows) {
                if ($updMap.ContainsKey($row.Module)) {
                    $info = $updMap[$row.Module]
                    $row.LatestVersion = [string]$info.Latest
                    $row.UpdateAvailable = [bool]$info.UpdateAvailable
                    if ($info.UpdateAvailable) {
                        $row.Selected = $true
                        $outdated++
                    }
                }
            }
            $script:UI.GridModules.ItemsSource = $null
            $script:UI.GridModules.ItemsSource = $rows
            if ($outdated -gt 0) { $script:UI.ChkUpdateAz.IsChecked = $true }
            $script:UI.PrgAudit.Value = 100
            $msg = ('Update check finished in {0}: {1} outdated module(s) found.' -f $script:AuditStopwatch.Elapsed.ToString('mm\:ss'), $outdated)
            $script:UI.TxtStatus.Text = $msg
            Add-UiLog -Level 'INFO' -Category 'Modules' -Message $msg
        } elseif ($script:Sync.Result -and $script:Sync.Result.PSObject.Properties['JobType'] -and $script:Sync.Result.JobType -eq 'ModuleInstall') {
            $mr = $script:Sync.Result
            Update-ModuleReadinessUi
            $script:UI.PrgAudit.Value = 100
            $summaryMsg = ('Module install complete in {0}: {1} installed, {2} already present, {3} failed.' -f `
                $script:AuditStopwatch.Elapsed.ToString('mm\:ss'), @($mr.Succeeded).Count, @($mr.Skipped).Count, @($mr.Failed).Count)
            $script:UI.TxtStatus.Text = $summaryMsg
            $lvl = if (@($mr.Failed).Count -gt 0) { 'WARN' } else { 'SUCCESS' }
            Add-UiLog -Level $lvl -Category 'Modules' -Message $summaryMsg
            $dlgBody = $summaryMsg
            if (@($mr.Succeeded).Count -gt 0) { $dlgBody += "`n`nInstalled:`n- " + (@($mr.Succeeded) -join "`n- ") }
            if (@($mr.Failed).Count -gt 0)    { $dlgBody += "`n`nFailed:`n- " + (@($mr.Failed) -join "`n- ") }
            $icon = if (@($mr.Failed).Count -gt 0) { 'Warning' } else { 'Information' }
            [System.Windows.MessageBox]::Show($dlgBody, 'Az PowerShell Module Installer', 'OK', $icon) | Out-Null
        } elseif ($script:Sync.Result) {
            Update-DashboardFromModel -Model $script:Sync.Result
            $script:UI.PrgAudit.Value = 100
            $script:UI.TxtStatus.Text = ('Audit complete in {0}. Found {1} findings (Posture Score: {2}/100).' -f `
                $script:AuditStopwatch.Elapsed.ToString('mm\:ss'), $script:Sync.Result.Posture.Total, $script:Sync.Result.Posture.Score)
            Add-UiLog -Level 'SUCCESS' -Category 'Audit' -Message $script:UI.TxtStatus.Text
            foreach ($mn in @($script:Sync.Result.ModuleNotes)) {
                Add-UiLog -Level 'WARN' -Category 'Module' -Message $mn
            }
        }
    }
})

# ===================================================================================================
# EVENT HANDLERS
# ===================================================================================================
$script:UI.BtnDemoMode.Add_Click({
    $script:IsDemoSession = $true
    $script:IsConnected = $false
    $script:CurrentOperator = 'demo-auditor@contoso.com (DEMO DATA)'
    $script:UI.TxtConnectionStatus.Text = 'DEMO DATA (Offline)'
    $script:UI.BtnDisconnect.IsEnabled = $true
    $script:UI.BdrDemoBanner.Visibility = 'Visible'
    Invoke-LoadSubscriptionsIntoUi -Subs @(
        [PSCustomObject]@{ Name = 'Contoso-Prod-Sub'; Id = '11111111-aaaa-4444-bbbb-000000000001' },
        [PSCustomObject]@{ Name = 'Contoso-DevTest-Sub'; Id = '22222222-cccc-4444-dddd-000000000002' },
        [PSCustomObject]@{ Name = 'Contoso-SharedServices-Sub'; Id = '33333333-eeee-4444-ffff-000000000003' }
    )
    Start-AuditWorker -UseDemo
})

$script:UI.BtnCheckUpdates.Add_Click({
    $rows = @($script:UI.GridModules.ItemsSource)
    if (@($rows | Where-Object { $_.Installed }).Count -eq 0) {
        [System.Windows.MessageBox]::Show('No Az modules are currently installed to check for updates.', $script:ToolName, 'OK', 'Information') | Out-Null
        return
    }
    $script:Sync.CancelRequested = $false
    $script:Sync.LastError = $null
    $script:Sync.Result = $null
    $script:Sync.ProgressPct = 5
    $script:Sync.ProgressStatus = 'Querying PSGallery for module updates...'
    Set-BusyState -Busy $true
    $script:AuditStopwatch.Restart()
    $script:UI.PrgAudit.Value = 5
    $script:WorkerPS = [powershell]::Create()
    $script:WorkerPS.Runspace = $script:Runspace
    $null = $script:WorkerPS.AddScript({
        param($mods)
        try {
            $res = Get-AuditModuleUpdates -CurrentModules $mods
            Set-AuditProgress -Percent 100 -Status 'Module update check complete.'
            $script:Sync.Result = $res
        } catch [System.OperationCanceledException] {
            $script:Sync.LastError = 'CANCELLED'
        } catch {
            $script:Sync.LastError = Get-AuditErrorText $_
        }
    }).AddArgument($rows)
    $script:WorkerAsync = $script:WorkerPS.BeginInvoke()
    $script:PollTimer.Start()
})

$script:UI.BtnInstallCoreAz.Add_Click({
    $upd = [bool]$script:UI.ChkUpdateAz.IsChecked
    Start-AzModuleInstallWorker -ModuleNames @('Az.Accounts', 'Az.Resources', 'Az.Compute', 'Az.Network', 'Az.Storage') -UpdateExisting:$upd
})

$script:UI.BtnInstallSelectedAz.Add_Click({
    try {
        [void]$script:UI.GridModules.CommitEdit([System.Windows.Controls.DataGridEditingUnit]::Cell, $true)
        [void]$script:UI.GridModules.CommitEdit([System.Windows.Controls.DataGridEditingUnit]::Row, $true)
    } catch { }
    $upd = [bool]$script:UI.ChkUpdateAz.IsChecked
    $selectedMods = @($script:UI.GridModules.ItemsSource | Where-Object { $_.Selected -and ($upd -or -not $_.Installed) } | ForEach-Object { [string]$_.Module })
    if ($selectedMods.Count -eq 0) {
        [System.Windows.MessageBox]::Show('Check one or more modules in the Az PowerShell Module Readiness grid first (enable "Update existing" to update installed modules).', $script:ToolName, 'OK', 'Information') | Out-Null
        return
    }
    Start-AzModuleInstallWorker -ModuleNames $selectedMods -UpdateExisting:$upd
})

$script:UI.BtnRefreshModules.Add_Click({
    Update-ModuleReadinessUi
    Add-UiLog -Level 'INFO' -Category 'Modules' -Message 'Refreshed Az PowerShell module readiness status.'
})

$script:UI.BtnConnectAzure.Add_Click({
    if (-not (Get-Module -ListAvailable -Name 'Az.Accounts')) {
        $ans = [System.Windows.MessageBox]::Show("The 'Az.Accounts' module is not installed.`n`nWould you like to install the core Az modules now for the current user (-Scope CurrentUser)?`n  • Az.Accounts`n  • Az.Resources`n  • Az.Compute`n  • Az.Network`n  • Az.Storage`n`nChoose 'No' to continue offline (use Demo Mode).", $script:ToolName, 'YesNo', 'Question')
        if ($ans -eq 'Yes') {
            $script:UI.MainTabs.SelectedIndex = 0
            Start-AzModuleInstallWorker -ModuleNames @('Az.Accounts', 'Az.Resources', 'Az.Compute', 'Az.Network', 'Az.Storage')
        }
        return
    }
    try {
        Import-Module Az.Accounts -ErrorAction Stop
        $tId = $script:UI.TxtTenantId.Text.Trim()
        $ctx = Get-AzContext -ErrorAction SilentlyContinue
        $needConnect = ($null -eq $ctx -or $null -eq $ctx.Account)
        if (-not $needConnect -and $tId -and $ctx.Tenant.Id -ne $tId) {
            $needConnect = $true
        }
        if ($needConnect) {
            $script:UI.TxtStatus.Text = 'Signing in to Azure...'
            $connectParams = @{ ErrorAction = 'Stop' }
            if ($tId) { $connectParams['Tenant'] = $tId }
            if ($ClientId -and $CertificateThumbprint -and $tId) {
                $connectParams['ServicePrincipal'] = $true
                $connectParams['ApplicationId'] = $ClientId
                $connectParams['CertificateThumbprint'] = $CertificateThumbprint
            }
            $null = Connect-AzAccount @connectParams
            $ctx = Get-AzContext -ErrorAction Stop
        }
        $subs = @(Get-AzSubscription -ErrorAction Stop | Where-Object { $_.State -eq 'Enabled' } | Sort-Object Name)
        if ($subs.Count -eq 0) {
            throw 'No enabled Azure subscriptions returned for the signed-in account.'
        }
        $script:IsConnected = $true
        $script:IsDemoSession = $false
        $script:CurrentOperator = [string]$ctx.Account.Id
        $script:UI.BdrDemoBanner.Visibility = 'Collapsed'
        $script:UI.TxtConnectionStatus.Text = ('Connected: {0}' -f $script:CurrentOperator)
        $script:UI.BtnDisconnect.IsEnabled = $true
        Invoke-LoadSubscriptionsIntoUi -Subs $subs
        $script:UI.TxtStatus.Text = ('Connected to Azure ({0} enabled subscription(s)). Click Run Audit.' -f $subs.Count)
        Add-UiLog -Level 'SUCCESS' -Category 'Auth' -Message ('Connected as {0} (Tenant {1}). Found {2} subscription(s).' -f $script:CurrentOperator, $ctx.Tenant.Id, $subs.Count)
    } catch {
        $msg = Get-AuditErrorText $_
        Add-UiLog -Level 'ERROR' -Category 'Auth' -Message ('Azure sign-in failed: {0}' -f $msg)
        $script:UI.TxtStatus.Text = 'Azure sign-in failed.'
        [System.Windows.MessageBox]::Show(('Azure sign-in failed: {0}' -f $msg), $script:ToolName, 'OK', 'Error') | Out-Null
    }
})

$script:UI.BtnDisconnect.Add_Click({
    if ($script:IsConnected -and (Get-Command Disconnect-AzAccount -ErrorAction SilentlyContinue)) {
        try { Disconnect-AzAccount -Scope Process -ErrorAction SilentlyContinue | Out-Null } catch { }
    }
    $script:IsConnected = $false
    $script:IsDemoSession = $false
    $script:CurrentOperator = ''
    $script:AvailableSubscriptions.Clear()
    $script:UI.LstSubscriptions.Items.Clear()
    $script:UI.BtnSubscriptions.IsEnabled = $false
    $script:UI.BtnDisconnect.IsEnabled = $false
    $script:UI.BdrDemoBanner.Visibility = 'Collapsed'
    $script:UI.TxtConnectionStatus.Text = 'Not connected'
    $script:UI.TxtStatus.Text = 'Disconnected.'
    Update-SubscriptionButtonText
    Add-UiLog -Level 'INFO' -Category 'Auth' -Message 'Disconnected session.'
})

$script:UI.BtnSubscriptions.Add_Click({ $script:UI.PopSubscriptions.IsOpen = (-not $script:UI.PopSubscriptions.IsOpen) })
$script:UI.BtnSubsAll.Add_Click({ foreach ($cb in $script:UI.LstSubscriptions.Items) { $cb.IsChecked = $true }; Update-SubscriptionButtonText })
$script:UI.BtnSubsNone.Add_Click({ foreach ($cb in $script:UI.LstSubscriptions.Items) { $cb.IsChecked = $false }; Update-SubscriptionButtonText })

$script:UI.BtnRunAudit.Add_Click({
    if ($script:IsDemoSession) { Start-AuditWorker -UseDemo } else { Start-AuditWorker }
})
$script:UI.BtnCancelAudit.Add_Click({
    $script:Sync.CancelRequested = $true
    $script:UI.TxtStatus.Text = 'Cancellation requested — stopping after current step...'
})

$script:UI.BtnBrowseOutput.Add_Click({
    $dlg = New-Object System.Windows.Forms.FolderBrowserDialog
    $dlg.SelectedPath = $script:UI.TxtOutputDir.Text
    $dlg.Description = 'Select folder for Azure Infrastructure Auditor reports and logs'
    if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
        $script:UI.TxtOutputDir.Text = $dlg.SelectedPath
        Save-CurrentPreferences
    }
})

$script:UI.BtnBrowseExceptions.Add_Click({
    $dlg = New-Object System.Windows.Forms.OpenFileDialog
    $dlg.Filter = 'JSON files (*.json)|*.json|All files (*.*)|*.*'
    $dlg.Title = 'Select exceptions.json suppression file'
    if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
        $script:UI.TxtExceptionsFile.Text = $dlg.FileName
        Save-CurrentPreferences
    }
})
$script:UI.BtnClearExceptions.Add_Click({
    $script:UI.TxtExceptionsFile.Text = ''
    Save-CurrentPreferences
})

$script:UI.CmbCurrency.Add_SelectionChanged({
    if ($script:SuppressCurrencyEvents) { return }
    $sel = $script:UI.CmbCurrency.SelectedItem
    if ($sel -and $sel.Tag -and $script:CurrencyCatalog.Contains([string]$sel.Tag)) {
        $script:UI.TxtFxRate.Text = ([double]$script:CurrencyCatalog[[string]$sel.Tag].Rate).ToString('0.####', [System.Globalization.CultureInfo]::InvariantCulture)
    }
    if ($script:AuditModel) {
        Update-ModelCurrencyDisplay -Model $script:AuditModel
        Apply-FindingsFilter
        Apply-UnusedFilter
    }
    Save-CurrentPreferences
})

$script:UI.TxtFxRate.Add_LostFocus({
    if ($script:SuppressCurrencyEvents) { return }
    if ($script:AuditModel) {
        Update-ModelCurrencyDisplay -Model $script:AuditModel
        Apply-FindingsFilter
        Apply-UnusedFilter
    }
    Save-CurrentPreferences
})

$script:UI.TxtFxRate.Add_KeyDown({
    if ($_.Key -eq 'Enter') {
        if ($script:AuditModel) {
            Update-ModelCurrencyDisplay -Model $script:AuditModel
            Apply-FindingsFilter
            Apply-UnusedFilter
        }
        Save-CurrentPreferences
    }
})

# Exports
$script:UI.BtnExportAll.Add_Click({
    if (-not $script:AuditModel) { return }
    try {
        $dir = Ensure-OutputDirectory
        $cur = Get-SelectedCurrencyInfo
        $expModel = Get-ExportModel
        $allDir = Export-AzureAuditAllBundle -Model $expModel -OutputFolder $dir -CurrencyInfo $cur
        Add-UiLog -Level 'SUCCESS' -Category 'Export' -Message ('Exported full audit bundle ({0}{1}): {2}' -f $cur.Code, $(if ($script:UI.ChkMaskPii.IsChecked) { ', PII Masked' } else { '' }), $allDir)
        $script:UI.TxtStatus.Text = ('Full export bundle saved: {0}' -f $allDir)
        $ans = [System.Windows.MessageBox]::Show(("Exported HTML, Markdown, 7 CSVs, JSON, and Remediation .ps1 ({0}) to:`n{1}`n`nOpen folder now?" -f $cur.Code, $allDir), $script:ToolName, 'YesNo', 'Information')
        if ($ans -eq 'Yes') { Start-Process -FilePath 'explorer.exe' -ArgumentList $allDir | Out-Null }
    } catch {
        [System.Windows.MessageBox]::Show((Get-AuditErrorText $_), $script:ToolName, 'OK', 'Error') | Out-Null
    }
})

$script:UI.BtnExportHtml.Add_Click({
    if (-not $script:AuditModel) { return }
    try {
        $dir = Ensure-OutputDirectory
        $cur = Get-SelectedCurrencyInfo
        $expModel = Get-ExportModel
        $path = Join-Path $dir ('Azure-InfraAudit_{0}.html' -f (Get-Date).ToString('yyyyMMdd_HHmmss'))
        $html = New-AzureAuditHtmlReport -Model $expModel -CurrencyInfo $cur
        [System.IO.File]::WriteAllText($path, $html, (New-Object System.Text.UTF8Encoding($false)))
        Add-UiLog -Level 'SUCCESS' -Category 'Export' -Message ('Saved HTML Executive Report ({0}): {1}' -f $cur.Code, $path)
        $script:UI.TxtStatus.Text = ('HTML report saved: {0}' -f $path)
        $ans = [System.Windows.MessageBox]::Show(("HTML Executive Report saved to:`n{0}`n`nOpen in default browser now?" -f $path), $script:ToolName, 'YesNo', 'Information')
        if ($ans -eq 'Yes') { Start-Process -FilePath $path | Out-Null }
    } catch {
        [System.Windows.MessageBox]::Show((Get-AuditErrorText $_), $script:ToolName, 'OK', 'Error') | Out-Null
    }
})

$script:UI.BtnExportMarkdown.Add_Click({
    if (-not $script:AuditModel) { return }
    try {
        $dir = Ensure-OutputDirectory
        $cur = Get-SelectedCurrencyInfo
        $expModel = Get-ExportModel
        $path = Join-Path $dir ('Azure-InfraAudit_{0}.md' -f (Get-Date).ToString('yyyyMMdd_HHmmss'))
        $md = New-AzureAuditMarkdownReport -Model $expModel -CurrencyInfo $cur
        [System.IO.File]::WriteAllText($path, $md, (New-Object System.Text.UTF8Encoding($false)))
        Add-UiLog -Level 'SUCCESS' -Category 'Export' -Message ('Saved Markdown Report ({0}): {1}' -f $cur.Code, $path)
        $script:UI.TxtStatus.Text = ('Markdown report saved: {0}' -f $path)
        $ans = [System.Windows.MessageBox]::Show(("Markdown Report saved to:`n{0}`n`nOpen now?" -f $path), $script:ToolName, 'YesNo', 'Information')
        if ($ans -eq 'Yes') { Start-Process -FilePath $path | Out-Null }
    } catch {
        [System.Windows.MessageBox]::Show((Get-AuditErrorText $_), $script:ToolName, 'OK', 'Error') | Out-Null
    }
})

$script:UI.BtnExportCsv.Add_Click({
    if (-not $script:AuditModel) { return }
    try {
        $dir = Ensure-OutputDirectory
        $cur = Get-SelectedCurrencyInfo
        $expModel = Get-ExportModel
        $bundle = Export-AzureAuditCsvBundle -Model $expModel -OutputFolder $dir -CurrencyInfo $cur
        Add-UiLog -Level 'SUCCESS' -Category 'Export' -Message ('Exported formula-safe CSV bundle ({0}): {1}' -f $cur.Code, $bundle)
        $script:UI.TxtStatus.Text = ('CSV bundle exported: {0}' -f $bundle)
        [System.Windows.MessageBox]::Show(("Exported 7 formula-injection-safe CSV files ({0}) to:`n{1}" -f $cur.Code, $bundle), $script:ToolName, 'OK', 'Information') | Out-Null
    } catch {
        [System.Windows.MessageBox]::Show((Get-AuditErrorText $_), $script:ToolName, 'OK', 'Error') | Out-Null
    }
})

$script:UI.BtnExportExcel.Add_Click({
    if (-not $script:AuditModel) { return }
    if (-not (Get-Module -ListAvailable -Name 'ImportExcel')) {
        $ans = [System.Windows.MessageBox]::Show("Excel (.xlsx) export requires the optional 'ImportExcel' module.`n`nInstall it now with:`n  Install-Module ImportExcel -Scope CurrentUser`n`nClick OK to copy that command to clipboard, or Cancel to use CSVs instead.", 'Optional Module Missing: ImportExcel', 'OKCancel', 'Information')
        if ($ans -eq 'OK') { [System.Windows.Clipboard]::SetText('Install-Module ImportExcel -Scope CurrentUser') }
        return
    }
    try {
        $dir = Ensure-OutputDirectory
        $cur = Get-SelectedCurrencyInfo
        $expModel = Get-ExportModel
        $path = Join-Path $dir ('Azure-InfraAudit_{0}.xlsx' -f (Get-Date).ToString('yyyyMMdd_HHmmss'))
        $null = Export-AzureAuditExcelWorkbook -Model $expModel -Path $path -CurrencyInfo $cur
        Add-UiLog -Level 'SUCCESS' -Category 'Export' -Message ('Saved Excel workbook ({0}): {1}' -f $cur.Code, $path)
        $script:UI.TxtStatus.Text = ('Excel workbook saved: {0}' -f $path)
        $ans = [System.Windows.MessageBox]::Show(("Excel workbook saved to:`n{0}`n`nOpen now?" -f $path), $script:ToolName, 'YesNo', 'Information')
        if ($ans -eq 'Yes') { Start-Process -FilePath $path | Out-Null }
    } catch {
        $errMsg = Get-AuditErrorText $_
        Add-UiLog -Level 'ERROR' -Category 'Export' -Message ('Excel export failed: {0}' -f $errMsg)
        if ($errMsg -match 'EPPlus\.dll|ImportExcel') {
            $fixCmd = 'Uninstall-Module ImportExcel -AllVersions -Force -ErrorAction SilentlyContinue; Install-Module ImportExcel -Scope CurrentUser -Force -AllowClobber'
            $ans = [System.Windows.MessageBox]::Show(("{0}`n`nClick Yes to copy the reinstall command to clipboard and export Excel-ready CSVs instead, or No to close." -f $errMsg), 'Excel Export Failed', 'YesNo', 'Warning')
            if ($ans -eq 'Yes') {
                [System.Windows.Clipboard]::SetText($fixCmd)
                try {
                    $bundle = Export-AzureAuditCsvBundle -Model $expModel -OutputFolder $dir -CurrencyInfo $cur
                    Add-UiLog -Level 'SUCCESS' -Category 'Export' -Message ('Fallback CSV bundle exported ({0}): {1}' -f $cur.Code, $bundle)
                    $script:UI.TxtStatus.Text = ('Repair command copied; CSV bundle exported: {0}' -f $bundle)
                } catch { }
            }
        } else {
            [System.Windows.MessageBox]::Show($errMsg, $script:ToolName, 'OK', 'Error') | Out-Null
        }
    }
})

$script:UI.BtnExportJson.Add_Click({
    if (-not $script:AuditModel) { return }
    try {
        $dir = Ensure-OutputDirectory
        $expModel = Get-ExportModel
        $path = Join-Path $dir ('Azure-InfraAudit_{0}.json' -f (Get-Date).ToString('yyyyMMdd_HHmmss'))
        $json = $expModel | ConvertTo-Json -Depth 8
        [System.IO.File]::WriteAllText($path, $json, (New-Object System.Text.UTF8Encoding($false)))
        Add-UiLog -Level 'SUCCESS' -Category 'Export' -Message ('Saved JSON snapshot: {0}' -f $path)
        $script:UI.TxtStatus.Text = ('JSON snapshot saved: {0}' -f $path)
        [System.Windows.MessageBox]::Show(("JSON snapshot saved to:`n{0}" -f $path), $script:ToolName, 'OK', 'Information') | Out-Null
    } catch {
        [System.Windows.MessageBox]::Show((Get-AuditErrorText $_), $script:ToolName, 'OK', 'Error') | Out-Null
    }
})

$script:UI.BtnExportRemediation.Add_Click({
    if (-not $script:AuditModel) { return }
    try {
        $dir = Ensure-OutputDirectory
        $cur = Get-SelectedCurrencyInfo
        $expModel = Get-ExportModel
        $path = Join-Path $dir ('Azure-InfraAudit_RemediationPlan_{0}.ps1' -f (Get-Date).ToString('yyyyMMdd_HHmmss'))
        $scriptText = New-AzureAuditRemediationScript -Model $expModel -CurrencyInfo $cur
        [System.IO.File]::WriteAllText($path, $scriptText, (New-Object System.Text.UTF8Encoding($false)))
        Add-UiLog -Level 'SUCCESS' -Category 'Export' -Message ('Saved review-only remediation script ({0}): {1}' -f $cur.Code, $path)
        $script:UI.TxtStatus.Text = ('Remediation plan saved: {0}' -f $path)
        [System.Windows.MessageBox]::Show(("Review-only remediation script saved to:`n{0}`n`nDefaults strictly to DRY-RUN. Review with CAB before running." -f $path), $script:ToolName, 'OK', 'Information') | Out-Null
    } catch {
        [System.Windows.MessageBox]::Show((Get-AuditErrorText $_), $script:ToolName, 'OK', 'Error') | Out-Null
    }
})

# Filter events
$script:UI.CmbFindSeverity.Add_SelectionChanged({ Apply-FindingsFilter })
$script:UI.CmbFindAuditor.Add_SelectionChanged({ Apply-FindingsFilter })
$script:UI.CmbFindSub.Add_SelectionChanged({ Apply-FindingsFilter })
$script:UI.ChkShowSuppressed.Add_Checked({ Apply-FindingsFilter })
$script:UI.ChkShowSuppressed.Add_Unchecked({ Apply-FindingsFilter })
$script:UI.TxtFindSearch.Add_TextChanged({ Apply-FindingsFilter })
$script:UI.CmbUnusedType.Add_SelectionChanged({ Apply-UnusedFilter })
$script:UI.CmbUnusedSub.Add_SelectionChanged({ Apply-UnusedFilter })
$script:UI.TxtUnusedSearch.Add_TextChanged({ Apply-UnusedFilter })
$script:UI.CmbVmPower.Add_SelectionChanged({ Apply-VmFilter })
$script:UI.CmbVmOs.Add_SelectionChanged({ Apply-VmFilter })
$script:UI.CmbVmSub.Add_SelectionChanged({ Apply-VmFilter })
$script:UI.TxtVmSearch.Add_TextChanged({ Apply-VmFilter })
$script:UI.CmbRbacRisk.Add_SelectionChanged({ Apply-RbacFilter })
$script:UI.CmbRbacType.Add_SelectionChanged({ Apply-RbacFilter })
$script:UI.CmbRbacSub.Add_SelectionChanged({ Apply-RbacFilter })
$script:UI.TxtRbacSearch.Add_TextChanged({ Apply-RbacFilter })
$script:UI.CmbPubSub.Add_SelectionChanged({ Apply-PublicExposureFilter })
$script:UI.TxtPubSearch.Add_TextChanged({ Apply-PublicExposureFilter })
$script:UI.CmbSaRisk.Add_SelectionChanged({ Apply-StorageFilter })
$script:UI.CmbSaSub.Add_SelectionChanged({ Apply-StorageFilter })
$script:UI.TxtSaSearch.Add_TextChanged({ Apply-StorageFilter })
$script:UI.CmbLogLevel.Add_SelectionChanged({ Update-LogView })

# Finding detail inspector
$script:UI.GridFindings.Add_SelectionChanged({
    $sel = $script:UI.GridFindings.SelectedItem
    if ($null -eq $sel) {
        $script:UI.TxtDetailHeader.Text = 'Select a finding to inspect full details and remediation guidance.'
        $script:UI.TxtDetailBody.Text = ''
        $script:UI.TxtDetailRec.Text = ''
        return
    }
    $script:UI.TxtDetailHeader.Text = ('[{0}] {1} — {2} ({3})' -f $sel.Severity, $sel.FindingId, $sel.ResourceName, $sel.Auditor)
    $script:UI.TxtDetailBody.Text   = ('{0} | {1} | ResourceId: {2}' -f $sel.Issue, $sel.Details, $sel.ResourceId)
    $script:UI.TxtDetailRec.Text    = ('Recommendation: {0}{1}' -f $sel.Recommendation, $(if ($sel.CisRef) { "  [$($sel.CisRef)]" } else { '' }))
})

$script:UI.BtnCopyResourceId.Add_Click({
    $sel = $script:UI.GridFindings.SelectedItem
    if ($sel -and $sel.ResourceId) { [System.Windows.Clipboard]::SetText([string]$sel.ResourceId) }
})
$script:UI.BtnCopyRec.Add_Click({
    $sel = $script:UI.GridFindings.SelectedItem
    if ($sel -and $sel.Recommendation) { [System.Windows.Clipboard]::SetText([string]$sel.Recommendation) }
})
$script:UI.BtnCopyLog.Add_Click({
    if ($script:UI.TxtActivityLog.Text) { [System.Windows.Clipboard]::SetText($script:UI.TxtActivityLog.Text) }
})
$script:UI.BtnOpenReports.Add_Click({
    try {
        $dir = Ensure-OutputDirectory
        Start-Process -FilePath 'explorer.exe' -ArgumentList $dir | Out-Null
    } catch { }
})

# Auto-launch demo mode if requested
$script:Window.Add_ContentRendered({
    if ($DemoMode) {
        $script:IsDemoSession = $true
        $script:CurrentOperator = 'demo-auditor@contoso.com (DEMO DATA)'
        $script:UI.TxtConnectionStatus.Text = 'DEMO DATA (Offline)'
        $script:UI.BtnDisconnect.IsEnabled = $true
        $script:UI.BdrDemoBanner.Visibility = 'Visible'
        Invoke-LoadSubscriptionsIntoUi -Subs @(
            [PSCustomObject]@{ Name = 'Contoso-Prod-Sub'; Id = '11111111-aaaa-4444-bbbb-000000000001' },
            [PSCustomObject]@{ Name = 'Contoso-DevTest-Sub'; Id = '22222222-cccc-4444-dddd-000000000002' },
            [PSCustomObject]@{ Name = 'Contoso-SharedServices-Sub'; Id = '33333333-eeee-4444-ffff-000000000003' }
        )
        if ($AutoRun) { Start-AuditWorker -UseDemo }
    }
})

# Clean shutdown
$script:Window.Add_Closed({
    Save-CurrentPreferences
    if ($script:PollTimer) { $script:PollTimer.Stop() }
    $script:Sync.CancelRequested = $true
    if ($script:WorkerPS) {
        try { $script:WorkerPS.Stop(); $script:WorkerPS.Dispose() } catch { }
    }
    if ($script:Runspace) {
        try { $script:Runspace.Close(); $script:Runspace.Dispose() } catch { }
    }
})

$null = $script:Window.ShowDialog()
