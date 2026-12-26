<#
.SYNOPSIS
Create the Kerberos identity a Linux collector uses to receive WEF: a service account, its SPN and a keytab.

.DESCRIPTION
Creates or reuses an AD user, maps host/<collector FQDN>@<REALM> to it with ktpass,
adds the http/<collector FQDN> SPN that WinRM clients ask for, and writes the keytab
the collector's admin installs. ktpass sets a random password on
the account, so no password is typed or shown. The account allows AES-256
only, so each host must too, and its password never expires. Running this again
gives a new key, and the collector then needs the new keytab.

Run on a domain-joined host with the ActiveDirectory module and ktpass, as a
user who can create users and write SPNs.

.PARAMETER CollectorFqdn
The collector's fully qualified name, as WEF clients reach it.

.PARAMETER AccountName
The service account's sAMAccountName, 20 characters at most.

.PARAMETER OrganizationalUnit
Where to create the account. The default is the domain's Users container.

.PARAMETER KeytabPath
Where to write the keytab.

.PARAMETER SkipPreflight
Skip Test-HyperiWefSetup.ps1 -Stage Preflight, to stage before the collector is reachable.

.EXAMPLE
.\New-HyperiCollectorIdentity.ps1 -CollectorFqdn wec.example.com -KeytabPath .\hosts-wec.keytab

.NOTES
A PowerShell port of the EdgeStream Hub keytab screen of the C# WEF wizard in DFE/XDR 2.1
(https://github.com/hyperi-io/edge-wef-wizard). It runs in Windows PowerShell 5.1 with nothing to
build or install. Why: docs/architecture.md.
#>
#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$')]
    [string]$CollectorFqdn,

    [ValidateLength(1, 20)]
    [string]$AccountName = 'hyperi-wec',

    [string]$OrganizationalUnit,

    [string]$KeytabPath = (Join-Path (Get-Location) 'hosts-wec.keytab'),

    [switch]$SkipPreflight
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

# Resolved against PowerShell's location, and checked before anything in AD changes.
$KeytabPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($KeytabPath)
if (-not (Test-Path -LiteralPath (Split-Path -Parent $KeytabPath) -PathType Container)) { throw "The folder for $KeytabPath does not exist." }

if (-not $SkipPreflight) {
    $failed = @(& (Join-Path $PSScriptRoot 'Test-HyperiWefSetup.ps1') -Stage Preflight -CollectorFqdn $CollectorFqdn -AccountName $AccountName | Where-Object { $_.Result -eq 'Fail' })
    if ($failed) { throw "Pre-flight failed, nothing changed:`n$(($failed | ForEach-Object { "$($_.Check): $($_.Detail)" }) -join "`n")" }
}

function Get-RandomSecret {
    # A throwaway password to create the account with, which ktpass replaces straight after.
    $bytes = New-Object byte[] 48
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $random.GetBytes($bytes) } finally { $random.Dispose() }
    $secret = New-Object Security.SecureString
    foreach ($character in ([Convert]::ToBase64String($bytes) + 'aA1!').ToCharArray()) { $secret.AppendChar($character) }
    $secret.MakeReadOnly()
    return $secret
}

$domain = Get-ADDomain
$server = $domain.PDCEmulator
$realm = $domain.DNSRoot.ToUpperInvariant()
$hostSpn = "host/$($CollectorFqdn.ToLowerInvariant())"
$httpSpn = "http/$($CollectorFqdn.ToLowerInvariant())"
$principal = "$hostSpn@$realm"
if (-not $OrganizationalUnit) { $OrganizationalUnit = "CN=Users,$($domain.DistinguishedName)" }

foreach ($spn in $hostSpn, $httpSpn) {
    $owner = Get-ADObject -Server $server -LDAPFilter "(servicePrincipalName=$spn)" -Properties sAMAccountName
    if ($owner -and $owner.sAMAccountName -ne $AccountName) {
        throw "$spn is already registered to $($owner.sAMAccountName). Remove it there first: setspn -D $spn $($owner.sAMAccountName)"
    }
}

$account = Get-ADUser -Server $server -Filter "sAMAccountName -eq '$AccountName'" -ErrorAction SilentlyContinue
if (-not $account -and $PSCmdlet.ShouldProcess($AccountName, 'Create service account')) {
    New-ADUser -Server $server -Name $AccountName -SamAccountName $AccountName -Path $OrganizationalUnit `
        -Description "Kerberos identity of the event collector $CollectorFqdn for WEF" -AccountPassword (Get-RandomSecret) `
        -Enabled $true -PasswordNeverExpires $true -CannotChangePassword $true
}
if ($PSCmdlet.ShouldProcess($AccountName, 'Allow AES-256 only')) {
    # The keytab has an AES-256 key alone, so a ticket of any other type can't be decrypted.
    Set-ADUser -Server $server -Identity $AccountName -KerberosEncryptionType AES256
}

function New-AdminOnlySecurity {
    # SYSTEM and Administrators only, owned by Administrators, nothing inherited.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Builds a security descriptor in memory.')]
    param([Security.AccessControl.FileSystemSecurity]$Security, [Security.AccessControl.InheritanceFlags]$Inherit = 'None')
    $administrators = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
    $Security.SetAccessRuleProtection($true, $false)
    $Security.SetOwner($administrators)
    foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
        $Security.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($sid)), 'FullControl', $Inherit, 'None', 'Allow')))
    }
    return $Security
}

if ($PSCmdlet.ShouldProcess($principal, "Map to $AccountName and write $KeytabPath")) {
    # ktpass gives the keytab its folder's permissions, so it writes into a new folder no one else can open.
    $target = $KeytabPath
    $stage = Join-Path (Split-Path -Parent $target) ".hyperi-keytab-$([guid]::NewGuid().ToString('N'))"
    $folderSecurity = New-AdminOnlySecurity (New-Object Security.AccessControl.DirectorySecurity) 'ContainerInherit, ObjectInherit'
    if ($PSVersionTable.PSEdition -eq 'Desktop') { [void][IO.Directory]::CreateDirectory($stage, $folderSecurity) }
    else { [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]$stage, $folderSecurity) }
    try {
        $staged = Join-Path $stage 'hosts-wec.keytab'
        $ErrorActionPreference = 'Continue'
        $output = & ktpass.exe /princ $principal /mapuser $AccountName '+rndPass' /crypto AES256-SHA1 /ptype KRB5_NT_PRINCIPAL '+Answer' /target $server /out $staged 2>&1 | ForEach-Object { "$_" }
        $exit = $LASTEXITCODE
        $ErrorActionPreference = 'Stop'
        if ($exit -ne 0 -or -not (Test-Path -LiteralPath $staged)) { throw "ktpass exited $exit`n$($output -join "`n")" }
        Set-Acl -LiteralPath $staged -AclObject (New-AdminOnlySecurity (New-Object Security.AccessControl.FileSecurity))
        # A file someone else left at the path keeps its owner, so it is replaced, never written over.
        if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target -Force }
        Move-Item -LiteralPath $staged -Destination $target
    }
    finally { Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue }
}

# Tickets for http/ use the account's key, so the host/ keytab decrypts them as well.
$current = Get-ADUser -Server $server -Filter "sAMAccountName -eq '$AccountName'" -Properties servicePrincipalName
$registered = if ($current) { @($current.servicePrincipalName) } else { @() }
if ($registered -notcontains $httpSpn -and $PSCmdlet.ShouldProcess($httpSpn, "Add SPN to $AccountName")) {
    Set-ADUser -Server $server -Identity $AccountName -ServicePrincipalNames @{ Add = $httpSpn }
}

[pscustomobject]@{
    Principal = $principal
    Spns      = @($hostSpn, $httpSpn)
    Account   = "$($domain.NetBIOSName)\$AccountName"
    Keytab    = $KeytabPath
}
