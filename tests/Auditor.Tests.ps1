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
$script:ToolVersion = '1.0.0'
$script:RepoUrl = 'https://github.com/ChrisMunnPS/Azure-InfraAuditor-GUI'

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
        ($output -join "`n") | Should Match 'VALIDATE_OK Version=1\.0\.0 Controls=86 WorkerFunctions=26'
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
    It 'detects unattached disks, unassociated PIPs, orphaned NICs, stale snapshots, empty RGs, and empty LBs' {
        $now = [datetime]::UtcNow
        $res = Invoke-UnusedResourceEvaluation -SubscriptionName 'SubA' -SubscriptionId 'sub-a' -SnapshotAgeDays 90 `
            -Disks @(@{ Name='d-free'; ResourceGroupName='rg1'; Location='eastus'; DiskState='Unattached'; ManagedBy=''; SkuName='Premium_LRS'; DiskSizeGB=100; TimeCreated=$now.AddDays(-120); Id='/d1' }) `
            -PublicIps @(@{ Name='pip-free'; ResourceGroupName='rg1'; Location='eastus'; SkuName='Standard'; AllocationMethod='Static'; IpAddress='1.2.3.4'; AssociatedTo='Unattached'; Id='/p1' }) `
            -Nics @(@{ Name='nic-free'; ResourceGroupName='rg1'; Location='eastus'; VirtualMachineId=''; PrivateEndpointId=''; PrivateIp='10.0.0.4'; PublicIpId=''; Id='/n1' }) `
            -Nsgs @(@{ Name='nsg-free'; ResourceGroupName='rg1'; Location='eastus'; AttachedSubnetCount=0; AttachedNicCount=0; CustomRuleCount=2; Id='/g1' }) `
            -Snapshots @(@{ Name='snap-old'; ResourceGroupName='rg1'; Location='eastus'; SkuName='Standard_LRS'; DiskSizeGB=200; TimeCreated=$now.AddDays(-100); SourceResourceId='/missing'; Id='/s1' }) `
            -ResourceGroups @(@{ Name='rg-empty'; Location='eastus'; ResourceCount=0; Id='/rg1' }) `
            -LoadBalancers @(@{ Name='lb-empty'; ResourceGroupName='rg1'; Location='eastus'; SkuName='Standard'; FrontendCount=1; BackendPoolCount=1; BackendMemberCount=0; Id='/lb1' }) `
            -ExistingDiskIds @{ '/existing' = $true }
        $res.UnusedResources.Count | Should Be 7
        ($res.Findings | Where-Object { $_.Category -eq 'Unattached Disk' }).Count | Should Be 1
        ($res.Findings | Where-Object { $_.Category -eq 'Stale Snapshot' }).Count | Should Be 1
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
    It 'detects RDP exposed via port range and downgrades unattached NSG severity' {
        $nsgs = @(
            @{ Id='/nsg-pub'; AttachedSubnetCount=1; AttachedNicCount=0; HasPublicIp=$true; AttachedToSummary='Subnet: web' },
            @{ Id='/nsg-orp'; AttachedSubnetCount=0; AttachedNicCount=0; HasPublicIp=$false; AttachedToSummary='None' }
        )
        $rules = @(
            @{ NsgName='nsg-pub'; NsgId='/nsg-pub'; ResourceGroupName='rg1'; RuleName='rdp-range'; Priority=100; Direction='Inbound'; Access='Allow'; Protocol='Tcp'; SourceAddressPrefix='0.0.0.0/0'; DestinationPortRange='3380-3395' },
            @{ NsgName='nsg-orp'; NsgId='/nsg-orp'; ResourceGroupName='rg1'; RuleName='allow-all'; Priority=100; Direction='Inbound'; Access='Allow'; Protocol='*'; SourceAddressPrefix='*'; DestinationPortRange='*' }
        )
        $pe = Invoke-PublicExposureEvaluation -SubscriptionName 'SubA' -SubscriptionId 's1' -Nsgs $nsgs -NsgRules $rules
        $pe.RiskyNsgRules.Count | Should Be 2
        ($pe.RiskyNsgRules | Where-Object { $_.NsgName -eq 'nsg-pub' }).Severity | Should Be 'Critical'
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
