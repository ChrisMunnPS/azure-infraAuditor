# Pester 3.4+ compatible automated test suite for Azure-InfraAuditor-GUI.ps1

$scriptPath = Split-Path -Path $PSScriptRoot -Parent
$guiScript  = Join-Path $scriptPath 'Azure-InfraAuditor-GUI.ps1'

# Load pure function definitions and reference catalogs via PowerShell AST without running the WPF dialog
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($guiScript, [ref]$tokens, [ref]$parseErrors)

# Define reference catalogs matching the script
$script:PrivilegedRbacRoles = @{
    'Owner'                                   = @{ Level = 'Critical'; Reason = 'Full access including access delegation.' }
    'User Access Administrator'               = @{ Level = 'Critical'; Reason = 'Can grant or revoke any Azure RBAC access.' }
    'Role Based Access Control Administrator' = @{ Level = 'Critical'; Reason = 'Can manage RBAC role assignments.' }
    'Contributor'                             = @{ Level = 'High';     Reason = 'Can manage all resources except RBAC.' }
    'Security Admin'                          = @{ Level = 'High';     Reason = 'Can modify security policies.' }
}
$script:SensitivePorts = @(
    @{ Port = 22;   Name = 'SSH';        Category = 'Management'; Severity = 'Critical'; CisRef = 'CIS 6.2' }
    @{ Port = 3389; Name = 'RDP';        Category = 'Management'; Severity = 'Critical'; CisRef = 'CIS 6.1' }
    @{ Port = 1433; Name = 'SQL Server'; Category = 'Database';   Severity = 'Critical'; CisRef = 'CIS 6.3' }
    @{ Port = 445;  Name = 'SMB';        Category = 'Management'; Severity = 'Critical'; CisRef = 'CIS 6.x' }
    @{ Port = 80;   Name = 'HTTP';       Category = 'Web';        Severity = 'Low';      CisRef = 'CIS 6.x' }
)
$script:DiskCostPerGbMonth = @{
    'Standard_LRS'    = 0.045
    'StandardSSD_LRS' = 0.075
    'Premium_LRS'     = 0.135
    'Snapshot_LRS'    = 0.050
    'Snapshot_ZRS'    = 0.063
    'Default'         = 0.060
}
$script:CurrencyCatalog = [ordered]@{
    'USD' = @{ Code = 'USD'; Symbol = '$'; Rate = 1.00; Label = 'USD ($)' }
    'GBP' = @{ Code = 'GBP'; Symbol = '£'; Rate = 0.79; Label = 'GBP (£)' }
    'EUR' = @{ Code = 'EUR'; Symbol = '€'; Rate = 0.92; Label = 'EUR (€)' }
    'JPY' = @{ Code = 'JPY'; Symbol = '¥'; Rate = 152.00; Label = 'JPY (¥)' }
}
$script:RequiredFinOpsTags = @('Owner', 'Environment', 'CostCenter')
$script:ToolVersion = (Get-Content -LiteralPath (Join-Path $scriptPath 'VERSION') -Raw -Encoding UTF8).Trim()
$script:RepoUrl = 'https://github.com/ChrisMunnPS/azure-infraAuditor'

$funcAsts = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)
foreach ($fa in $funcAsts) {
    . ([scriptblock]::Create($fa.Extent.Text))
}

Describe 'Azure-InfraAuditor-GUI Syntax and Headless Validation' {
    It 'parses cleanly with zero syntax errors' {
        $parseErrors.Count | Should Be 0
    }

    It 'passes -ValidateOnly with exit code 0 and VALIDATE_OK marker' {
        $output = & powershell.exe -NoProfile -STA -File $guiScript -ValidateOnly 2>&1
        $LASTEXITCODE | Should Be 0
        ($output -join "`n") | Should Match ('VALIDATE_OK Version=' + [regex]::Escape($script:ToolVersion) + ' Controls=107 WorkerFunctions=36')
    }

    It 'keeps version synchronized across VERSION, script, README, and CHANGELOG' {
        $ver = $script:ToolVersion
        $ver | Should Match '^\d+\.\d+\.\d+$'
        $rawScript = Get-Content -LiteralPath $guiScript -Raw -Encoding UTF8
        $rawScript | Should Match ('Version\s*:\s*' + [regex]::Escape($ver))
        $rawScript | Should Match ('\$script:ToolVersion\s*=\s*''' + [regex]::Escape($ver) + '''')
        $rawScript | Should Match ('Title="Azure Infrastructure Auditor v' + [regex]::Escape($ver))
        $rawScript | Should Match ('x:Name="TxtVersionBadge" Text="v' + [regex]::Escape($ver) + '"')
        $rawReadme = Get-Content -LiteralPath (Join-Path $scriptPath 'README.md') -Raw -Encoding UTF8
        $rawReadme | Should Match ('badge/version-' + [regex]::Escape($ver))
        $rawReadme | Should Match ('\*\*Version:\*\*\s*`' + [regex]::Escape($ver) + '`')
        $rawChlog = Get-Content -LiteralPath (Join-Path $scriptPath 'CHANGELOG.md') -Raw -Encoding UTF8
        $rawChlog | Should Match ('## \[' + [regex]::Escape($ver) + '\]')
    }

    It 'does not invoke mutating Azure cmdlets inside the main script' {
        $cmds = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) |
            ForEach-Object { $_.GetCommandName() } |
            Where-Object { $_ -and $_ -match '^(Remove-Az|Update-Az|Stop-Az|Start-Az(?!ModuleInstallWorker)|Restart-Az|Set-AzStorage|Set-AzNetwork|Set-AzVM|Set-AzResource|Set-AzRole|New-Az(?!ureAudit))' }
        @($cmds).Count | Should Be 0
    }
}

Describe 'Security Encoders and Parsers' {
    It 'neutralizes CSV formula injection characters' {
        ConvertTo-AuditSafeCsvCell '=cmd|"/C calc"!A0' | Should Be "'=cmd|`"/C calc`"!A0"
        ConvertTo-AuditSafeCsvCell '+SUM(A1:A2)'     | Should Be "'+SUM(A1:A2)"
        ConvertTo-AuditSafeCsvCell '@import'         | Should Be "'@import"
    }

    It 'preserves negative numeric values in CSV export' {
        ConvertTo-AuditSafeCsvCell '-42.50' | Should Be '-42.50'
        ConvertTo-AuditSafeCsvCell '0'      | Should Be '0'
    }

    It 'HTML-encodes untrusted characters to prevent XSS' {
        $enc = ConvertTo-AuditHtmlSafe '<script>alert("x")</script>'
        $enc | Should Not Match '<script>'
        $enc | Should Match '&lt;script&gt;'
    }

    It 'expands single ports, reversed ranges, arrays, and wildcards' {
        $r1 = @(ConvertTo-AuditPortRanges -SingleRange '3380-3395' -MultiRanges $null)
        $r1.Count | Should Be 1
        $r1[0].Start | Should Be 3380
        $r1[0].End   | Should Be 3395

        $r2 = @(ConvertTo-AuditPortRanges -SingleRange '80' -MultiRanges @('22', '1433'))
        $r2.Count | Should Be 2
        $r2[0].Start | Should Be 22
        $r2[1].Start | Should Be 1433

        $r3 = @(ConvertTo-AuditPortRanges -SingleRange '*' -MultiRanges $null)
        $r3[0].IsWildcard | Should Be $true
    }

    It 'classifies RBAC scope levels accurately' {
        Get-RbacScopeLevel '/' | Should Be 'Root'
        Get-RbacScopeLevel '/providers/Microsoft.Management/managementGroups/mg-root' | Should Be 'ManagementGroup'
        Get-RbacScopeLevel '/subscriptions/11111111-1111-1111-1111-111111111111' | Should Be 'Subscription'
        Get-RbacScopeLevel '/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-prod' | Should Be 'ResourceGroup'
        Get-RbacScopeLevel '/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-prod/providers/Microsoft.Compute/virtualMachines/vm1' | Should Be 'Resource'
    }
    It 'rejects non-allowlisted module names in Install-AuditAzModules' {
        { Install-AuditAzModules -ModuleNames @('Evil.UnlistedModule') } | Should Throw
    }
}

Describe 'Unused Resource Detector' {
    It 'detects unattached disks, unassociated PIPs, orphaned NICs, stale snapshots, empty RGs, empty LBs, route tables, NAT gateways, and empty App Service Plans' {
        $now = [datetime]::UtcNow
        $res = Invoke-UnusedResourceEvaluation -SubscriptionName 'SubA' -SubscriptionId 'sub-a' -SnapshotAgeDays 90 `
            -Disks @(@{ Name='d-free'; ResourceGroupName='rg1'; Location='eastus'; DiskState='Unattached'; ManagedBy=''; SkuName='Premium_LRS'; DiskSizeGB=100; TimeCreated=$now.AddDays(-120); Id='/d1' }) `
            -PublicIps @(@{ Name='pip-free'; ResourceGroupName='rg1'; Location='eastus'; SkuName='Standard'; AllocationMethod='Static'; IpAddress='1.2.3.4'; AssociatedTo='Unattached'; Id='/p1' }) `
            -Nics @(@{ Name='nic-free'; ResourceGroupName='rg1'; Location='eastus'; VirtualMachineId=''; PrivateEndpointId=''; PrivateIp='10.0.0.4'; PublicIpId=''; Id='/n1' }) `
            -Nsgs @(@{ Name='nsg-free'; ResourceGroupName='rg1'; Location='eastus'; AttachedSubnetCount=0; AttachedNicCount=0; CustomRuleCount=2; Id='/g1' }) `
            -Snapshots @(@{ Name='snap-old'; ResourceGroupName='rg1'; Location='eastus'; SkuName='Standard_LRS'; DiskSizeGB=200; TimeCreated=$now.AddDays(-100); SourceResourceId='/missing'; Id='/s1' }) `
            -ResourceGroups @(@{ Name='rg-empty'; Location='eastus'; ResourceCount=0; Id='/rg1' }) `
            -LoadBalancers @(@{ Name='lb-empty'; ResourceGroupName='rg1'; Location='eastus'; SkuName='Standard'; FrontendCount=1; BackendPoolCount=1; BackendMemberCount=0; Id='/lb1' }) `
            -RouteTables @(@{ Name='rt-empty'; ResourceGroupName='rg1'; Location='eastus'; SubnetCount=0; RouteCount=2; Id='/rt1' }) `
            -NatGateways @(@{ Name='nat-empty'; ResourceGroupName='rg1'; Location='eastus'; SubnetCount=0; Id='/nat1' }) `
            -AppServicePlans @(@{ Name='asp-empty'; ResourceGroupName='rg1'; Location='eastus'; Tier='Standard'; SkuName='S1'; NumberOfSites=0; Id='/asp1' }) `
            -ExistingDiskIds @{ '/existing' = $true }
        $res.UnusedResources.Count | Should Be 10
        ($res.Findings | Where-Object { $_.Category -eq 'Unattached Disk' }).Count | Should Be 1
        ($res.Findings | Where-Object { $_.Category -eq 'Unused NAT Gateway' }).Count | Should Be 1
        ($res.Findings | Where-Object { $_.Category -eq 'Empty App Service Plan' }).Count | Should Be 1
    }
}

Describe 'Azure VM Inventory Hygiene' {
    It 'escalates missing NSG to Critical when VM has a Public IP' {
        $vm = [PSCustomObject]@{
            SubscriptionName='SubA'; SubscriptionId='sub-a'; ResourceGroup='rg1'; VmName='vm-exposed'
            VmSize='Standard_D2s_v5'; OsType='Windows'; PowerState='running'; PublicIps='20.1.2.3 (pip1)'
            Subnet='snet1'; NsgName='None'; IsUnmanagedDisk=$true; ManagedIdentity='None'
            BootDiagnosticsEnabled=$false; DiskEncryptedHostOrAde=$false; ResourceId='/vm1'
        }
        $f = @(Invoke-VmHygieneEvaluation -VmRecords @($vm))
        ($f | Where-Object { $_.Category -eq 'Missing NSG' }).Severity | Should Be 'Critical'
        ($f | Where-Object { $_.Category -eq 'Unmanaged Disk' }).Severity | Should Be 'High'
    }
}

Describe 'Azure RBAC Auditor' {
    It 'flags excessive Owners, external guest Owners, orphaned assignments, and Classic Admins' {
        $assigns = @(
            @{ DisplayName='u1'; SignInName='u1@c.com'; ObjectType='User'; ObjectId='1'; RoleDefinitionName='Owner'; Scope='/subscriptions/s1'; RoleAssignmentId='/r1' },
            @{ DisplayName='u2'; SignInName='u2@c.com'; ObjectType='User'; ObjectId='2'; RoleDefinitionName='Owner'; Scope='/subscriptions/s1'; RoleAssignmentId='/r2' },
            @{ DisplayName='u3'; SignInName='u3@c.com'; ObjectType='User'; ObjectId='3'; RoleDefinitionName='Owner'; Scope='/subscriptions/s1'; RoleAssignmentId='/r3' },
            @{ DisplayName='g1'; SignInName='g1_p.io#EXT#@c.onmicrosoft.com'; ObjectType='User'; ObjectId='4'; RoleDefinitionName='Owner'; Scope='/subscriptions/s1'; RoleAssignmentId='/r4' },
            @{ DisplayName='dead'; SignInName=''; ObjectType='Unknown'; ObjectId='dead'; RoleDefinitionName='Contributor'; Scope='/subscriptions/s1/resourceGroups/rg1'; RoleAssignmentId='/r5' },
            @{ DisplayName='co'; SignInName='co@c.com'; ObjectType='User'; ObjectId='6'; RoleDefinitionName='CoAdministrator'; Scope='/subscriptions/s1'; IsClassicAdmin=$true; RoleAssignmentId='/r6' }
        )
        $r = Invoke-RbacEvaluation -SubscriptionName 'SubA' -SubscriptionId 's1' -Assignments $assigns
        $r.OwnerCount | Should Be 4
        ($r.Findings | Where-Object { $_.Category -eq 'Excessive Owners' }).Count | Should Be 1
        ($r.Findings | Where-Object { $_.Category -eq 'Orphaned Assignment' }).Count | Should Be 1
        ($r.Findings | Where-Object { $_.Category -eq 'Classic Administrator' }).Count | Should Be 1
    }
}

Describe 'Public Exposure Auditor' {
    It 'detects RDP exposed via port range, downgrades unattached NSGs, and detects Deny priority shadowing' {
        $nsgs = @(
            @{ Id='/nsg-pub'; AttachedSubnetCount=1; AttachedNicCount=0; HasPublicIp=$true; AttachedToSummary='Subnet: web' },
            @{ Id='/nsg-orp'; AttachedSubnetCount=0; AttachedNicCount=0; HasPublicIp=$false; AttachedToSummary='None' }
        )
        $rules = @(
            @{ NsgName='nsg-pub'; NsgId='/nsg-pub'; ResourceGroupName='rg1'; RuleName='deny-ssh'; Priority=100; Direction='Inbound'; Access='Deny'; Protocol='Tcp'; SourceAddressPrefix='*'; DestinationPortRange='22' },
            @{ NsgName='nsg-pub'; NsgId='/nsg-pub'; ResourceGroupName='rg1'; RuleName='allow-ssh-shadowed'; Priority=200; Direction='Inbound'; Access='Allow'; Protocol='Tcp'; SourceAddressPrefix='Internet'; DestinationPortRange='22' },
            @{ NsgName='nsg-pub'; NsgId='/nsg-pub'; ResourceGroupName='rg1'; RuleName='rdp-range'; Priority=110; Direction='Inbound'; Access='Allow'; Protocol='Tcp'; SourceAddressPrefix='0.0.0.0/0'; DestinationPortRange='3380-3395' },
            @{ NsgName='nsg-orp'; NsgId='/nsg-orp'; ResourceGroupName='rg1'; RuleName='allow-all'; Priority=100; Direction='Inbound'; Access='Allow'; Protocol='*'; SourceAddressPrefix='*'; DestinationPortRange='*' }
        )
        $pe = Invoke-PublicExposureEvaluation -SubscriptionName 'SubA' -SubscriptionId 's1' -Nsgs $nsgs -NsgRules $rules
        $pe.RiskyNsgRules.Count | Should Be 3
        ($pe.RiskyNsgRules | Where-Object { $_.RuleName -eq 'rdp-range' }).Severity | Should Be 'Critical'
        ($pe.RiskyNsgRules | Where-Object { $_.RuleName -eq 'allow-ssh-shadowed' }).Severity | Should Be 'Info'
        ($pe.RiskyNsgRules | Where-Object { $_.RuleName -eq 'allow-ssh-shadowed' }).ExposureState | Should Match 'Shadowed'
        ($pe.RiskyNsgRules | Where-Object { $_.NsgName -eq 'nsg-orp' }).Severity | Should Be 'Medium'
    }
}

Describe 'Storage Security Auditor' {
    It 'flags insecure HTTP, legacy TLS, public containers, open firewall, and shared keys' {
        $sa = @{
            Name='stbad'; ResourceGroupName='rg1'; Location='eastus'; Kind='Storage'; SkuName='Standard_LRS'
            EnableHttpsTrafficOnly=$false; MinimumTlsVersion='TLS1_0'; AllowBlobPublicAccess=$true
            PublicContainerNames=@('public-docs (Blob)'); ContainerCheckStatus='Checked'
            AllowSharedKeyAccess=$true; DefaultToOAuthAuthentication=$false; PublicNetworkAccess='Enabled'
            NetworkDefaultAction='Allow'; PrivateEndpointCount=0; AllowCrossTenantReplication=$true
            KeySource='Microsoft.Storage'; RequireInfrastructureEncryption=$false; BlobSoftDeleteEnabled=$false
            BlobVersioningEnabled=$false; IsSftpEnabled=$false; IsNfsV3Enabled=$false; HasWildcardIpRule=$false; Id='/sa1'
        }
        $res = Invoke-StorageSecurityEvaluation -SubscriptionName 'SubA' -SubscriptionId 's1' -StorageAccounts @($sa)
        $res.StorageAccounts[0].RiskLevel | Should Be 'Critical'
        ($res.Findings | Where-Object { $_.Category -eq 'Public Container' }).Count | Should Be 1
        ($res.Findings | Where-Object { $_.Category -eq 'Insecure Transfer' }).Count | Should Be 1
        ($res.Findings | Where-Object { $_.Category -eq 'Weak TLS' }).Count | Should Be 1
        ($res.Findings | Where-Object { $_.Category -eq 'Network Exposure' }).Count | Should Be 1
    }
}

Describe 'Demo Dataset and Hardened Exports' {
    It 'generates valid Demo dataset, XSS-safe HTML report, formula-safe CSV bundle, and dry-run remediation script' {
        $demo = New-AzureAuditDemoDataset -SnapshotAgeDays 90
        $demo.IsDemo | Should Be $true
        $demo.Findings.Count | Should BeGreaterThan 20

        $html = New-AzureAuditHtmlReport -Model $demo
        $html | Should Match 'DEMO DATA'
        $html | Should Match 'Azure Infrastructure Audit'
        $html | Should Not Match '\$\$'

        ConvertTo-AuditMarkdownCell "a|b`n<script>" | Should Be 'a\|b &lt;script&gt;'
        $gbpInfo = Resolve-AuditCurrencyInfo -Code 'GBP'
        Convert-AuditCurrencyFromUsd -UsdAmount 100 -Rate $gbpInfo.Rate -CurrencyCode 'GBP' | Should Be 79
        Format-AuditMoney -Amount 1234.5 -Symbol '£' -CurrencyCode 'GBP' | Should Be '£1,234.50'
        Get-AzurePortalUrl -ResourceId '/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg1' -TenantId '22222222-2222-2222-2222-222222222222' | Should Match '^https://portal\.azure\.com/#@'

        $md = New-AzureAuditMarkdownReport -Model $demo -CurrencyInfo $gbpInfo
        $md | Should Match 'DEMO DATA'
        $md | Should Match '£'
        $md | Should Match '## Executive Summary'
        $md | Should Match '## Prioritized Findings'
        $md | Should Match '## Storage Account Security Matrix'

        $allDir = Export-AzureAuditAllBundle -Model $demo -OutputFolder $TestDrive -CurrencyInfo $gbpInfo
        (Get-ChildItem -LiteralPath $allDir -File).Count | Should Be 4
        (Get-ChildItem -LiteralPath $allDir -Recurse -Filter '*.csv').Count | Should Be 7

        $masked = New-AuditMaskedModel -Model $demo
        $masked.IsMasked | Should Be $true
        $masked.TenantId | Should Not Be $demo.TenantId
        $masked.RbacAssignments[0].PrincipalName | Should Match '^USER-'
        $demo.RbacAssignments[0].PrincipalName | Should Not Match '^USER-'
        (New-AzureAuditHtmlReport -Model $masked -CurrencyInfo $gbpInfo) | Should Match 'PII MASKED'
        (New-AzureAuditMarkdownReport -Model $masked -CurrencyInfo $gbpInfo) | Should Match 'PII MASKED'

        $bundleDir = Export-AzureAuditCsvBundle -Model $demo -OutputFolder $TestDrive
        (Get-ChildItem -LiteralPath $bundleDir -Filter '*.csv').Count | Should Be 7

        $rem = New-AzureAuditRemediationScript -Model $demo
        $rem | Should Match 'DRY-RUN ONLY'
        $rem | Should Match 'SupportsShouldProcess'
        $remTokens = $null; $remErrs = $null
        [System.Management.Automation.Language.Parser]::ParseInput($rem, [ref]$remTokens, [ref]$remErrs) | Out-Null
        $remErrs.Count | Should Be 0
    }
}
