<#
.SYNOPSIS
    Entra ID identity hygiene scan with the Microsoft Graph PowerShell SDK.

.DESCRIPTION
    Reports app registration secrets and certificates that are expired or expiring
    within -Days, app registrations with no owners, and service principals holding
    high-risk Microsoft Graph application permissions.

    Signs in interactively (delegated) with the read-only Application.Read.All scope.

.EXAMPLE
    Install-Module Microsoft.Graph.Applications -Scope CurrentUser
    ./Invoke-EntraHygieneScan.ps1 -Days 30
#>
param(
    [Parameter(Mandatory)][string]$TenantId,
    [int]$Days = 30,
    [string]$OutFile = "./reports/report-powershell.csv"
)

$ErrorActionPreference = "Stop"
$HighRisk = @(
    "RoleManagement.ReadWrite.Directory", "AppRoleAssignment.ReadWrite.All",
    "Application.ReadWrite.All", "Directory.ReadWrite.All", "User.ReadWrite.All",
    "Group.ReadWrite.All", "UserAuthenticationMethod.ReadWrite.All",
    "Policy.ReadWrite.ConditionalAccess", "Domain.ReadWrite.All", "Mail.ReadWrite",
    "Mail.Send", "Files.ReadWrite.All", "Sites.ReadWrite.All", "Sites.FullControl.All"
)

Connect-MgGraph -TenantId $TenantId -Scopes "Application.Read.All" -NoWelcome
$now = Get-Date
$findings = [System.Collections.Generic.List[object]]::new()

# 1 and 2: expiring credentials and missing owners
$apps = Get-MgApplication -All -Property Id, AppId, DisplayName, PasswordCredentials, KeyCredentials
foreach ($app in $apps) {
    $creds = @($app.PasswordCredentials | ForEach-Object { [pscustomobject]@{ Type = "Secret"; Name = $_.DisplayName; End = $_.EndDateTime } }) +
             @($app.KeyCredentials      | ForEach-Object { [pscustomobject]@{ Type = "Certificate"; Name = $_.DisplayName; End = $_.EndDateTime } })
    foreach ($c in $creds) {
        $daysLeft = [int][math]::Floor(($c.End - $now).TotalDays)
        if ($daysLeft -le $Days) {
            $findings.Add([pscustomobject]@{
                Finding  = "Expiring $($c.Type)"
                Object   = $app.DisplayName
                Detail   = "'$($c.Name)' expires $($c.End.ToString('yyyy-MM-dd')) ($daysLeft days)"
                Severity = if ($daysLeft -le 7) { "High" } else { "Medium" }
            })
        }
    }
    if (-not (Get-MgApplicationOwner -ApplicationId $app.Id -All)) {
        $findings.Add([pscustomobject]@{ Finding = "No owner"; Object = $app.DisplayName; Detail = "App registration has no owners"; Severity = "Medium" })
    }
}

# 3: high-risk Microsoft Graph application permissions
$graphSp = Get-MgServicePrincipal -Filter "appId eq '00000003-0000-0000-c000-000000000000'" -Property Id, AppRoles
$roleNames = @{}
$graphSp.AppRoles | ForEach-Object { $roleNames[$_.Id] = $_.Value }

$sps = Get-MgServicePrincipal -All -Filter "servicePrincipalType eq 'Application'" -Property Id, AppId, DisplayName
foreach ($sp in $sps) {
    $assignments = Get-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $sp.Id -All |
        Where-Object { $_.ResourceId -eq $graphSp.Id }
    foreach ($a in $assignments) {
        $perm = $roleNames[$a.AppRoleId]
        if ($HighRisk -contains $perm) {
            $findings.Add([pscustomobject]@{ Finding = "High-risk permission"; Object = $sp.DisplayName; Detail = $perm; Severity = "High" })
        }
    }
}

New-Item -ItemType Directory -Force -Path (Split-Path $OutFile) | Out-Null
$findings | Sort-Object Severity, Finding | Format-Table -AutoSize
$findings | Export-Csv -Path $OutFile -NoTypeInformation
Write-Host "`n$($findings.Count) findings written to $OutFile"
Disconnect-MgGraph | Out-Null
