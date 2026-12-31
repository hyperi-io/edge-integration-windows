<#
.SYNOPSIS
Create the Kerberos identity a Linux collector uses to receive WEF: a service account, its SPNs and a keytab or a password.

.DESCRIPTION
With a keytab, for a collector that takes Kerberos over HTTP on 5985. Creates or
reuses an AD user, maps host/<collector FQDN>@<REALM> to it with ktpass,
adds the http/<collector FQDN> SPN that WinRM clients ask for, and writes the keytab
the collector's admin installs. ktpass sets a random password on
the account, so no password is typed or shown. Running this again gives a new
key, and the collector then needs the new keytab.

With -PasswordFile, for a collector that takes Kerberos inside HTTPS and makes
the key itself. Creates the account with the http/ names alone and writes its
password to a new file only administrators can open. It returns what the
collector needs, and a check value the collector can compare with its own.

The account allows AES-256 only, so each host must too, and its password never
expires. Run on a domain-joined host with the ActiveDirectory module, as a user
who can create users and write SPNs, in an elevated session. A keytab needs
ktpass as well.

.PARAMETER CollectorFqdn
The collector's fully qualified name, as WEF clients reach it. A password's
account takes several.

.PARAMETER AccountName
The service account's sAMAccountName, 20 characters at most.

.PARAMETER OrganizationalUnit
Where to create the account. The default is the domain's Users container.

.PARAMETER KeytabPath
Where to write the keytab.

.PARAMETER PasswordFile
The new file to write the password to. With -Rotate -Apply, the file -Rotate wrote.
Delete it once the collector and the account both have the password.

.PARAMETER Rotate
Write a new password to a new file and return its check value. The account keeps
its old password until -Apply, so the collector can have both first.

.PARAMETER Apply
With -Rotate, set the password in -PasswordFile on the account.

.PARAMETER Check
Check a password's account, its names and whether every domain controller has
the same password. It says when the one before it can go, and changes nothing.

.PARAMETER Uninstall
Delete the account, after asking. It has to have no names but -CollectorFqdn's,
no groups and no delegation. The keytab or password on the collector is the
collector's to delete.

.EXAMPLE
.\New-HyperiCollectorIdentity.ps1 -CollectorFqdn wec.example.com -KeytabPath .\hosts-wec.keytab

.EXAMPLE
.\New-HyperiCollectorIdentity.ps1 -CollectorFqdn wec.example.com -PasswordFile .\wec.password

.NOTES
The keytab half is a PowerShell port of the EdgeStream Hub keytab screen of the C# WEF wizard in
DFE/XDR 2.1 (https://github.com/hyperi-io/edge-wef-wizard). Why: docs/architecture.md.
#>
#Requires -Version 5.1
#Requires -PSEdition Desktop
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', 'PasswordFile', Justification = 'A path. No parameter takes a password.')]
[CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Keytab')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Keytab')]
    [Parameter(Mandatory, ParameterSetName = 'Password')]
    [Parameter(Mandatory, ParameterSetName = 'Check')]
    [Parameter(Mandatory, ParameterSetName = 'Remove')]
    [ValidatePattern('^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$')]
    [string[]]$CollectorFqdn,

    [ValidateLength(1, 20)]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]*$')]
    [string]$AccountName = 'hyperi-wec',

    [Parameter(ParameterSetName = 'Keytab')]
    [Parameter(ParameterSetName = 'Password')]
    [string]$OrganizationalUnit,

    [Parameter(ParameterSetName = 'Keytab')]
    [string]$KeytabPath = (Join-Path (Get-Location) 'hosts-wec.keytab'),

    [Parameter(Mandatory, ParameterSetName = 'Password')]
    [Parameter(Mandatory, ParameterSetName = 'Rotate')]
    [string]$PasswordFile,

    [Parameter(Mandatory, ParameterSetName = 'Rotate')]
    [switch]$Rotate,

    [Parameter(ParameterSetName = 'Rotate')]
    [switch]$Apply,

    [Parameter(Mandatory, ParameterSetName = 'Check')]
    [switch]$Check,

    [Parameter(Mandatory, ParameterSetName = 'Remove')]
    [switch]$Uninstall
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

# How -Rotate, -Check and -Uninstall know an account is this script's. The name it was made with follows.
$Mark = 'Signs Windows hosts in to an event collector. Made by New-HyperiCollectorIdentity.ps1 as '
# The same for a keytab's account. The collector's name follows.
$KeytabMark = 'Kerberos identity of the event collector '
$AccountProperties = 'Description', 'servicePrincipalName', 'userPrincipalName', 'MemberOf', 'LockedOut', 'PasswordNeverExpires', 'PasswordNotRequired', 'AccountNotDelegated', 'TrustedForDelegation', 'TrustedToAuthForDelegation', 'msDS-AllowedToDelegateTo', 'msDS-SupportedEncryptionTypes'

function Get-RandomSecret {
    # 64 letters and digits, about 380 bits, as any domain user can ask for a ticket and guess at the password offline.
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    $byte = New-Object byte[] 1
    try {
        do {
            $text = New-Object Text.StringBuilder
            while ($text.Length -lt 64) {
                $random.GetBytes($byte)
                # 248 is 4 x 62. A byte above it would favour some characters.
                if ($byte[0] -lt 248) { [void]$text.Append($alphabet[$byte[0] % 62]) }
            }
        } until ("$text" -cmatch '[A-Z]' -and "$text" -cmatch '[a-z]' -and "$text" -match '[0-9]')
    }
    finally { $random.Dispose() }
    return "$text"
}

function Get-SecureText {
    param([string]$Text)
    return (New-Object Net.NetworkCredential('', $Text)).SecurePassword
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

function Test-AdminOnly {
    param([IO.FileStream]$Stream)
    $trusted = 'S-1-5-18', 'S-1-5-32-544'
    $security = $Stream.GetAccessControl()
    $owner = $security.GetOwner([Security.Principal.SecurityIdentifier])
    $others = @($security.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $trusted })
    return $owner -and $owner.Value -in $trusted -and -not $others
}

function Write-SecretFile {
    # Fails where the file exists. Its permissions are there before the password is, and FAT keeps none.
    param([string]$Path, [string]$Text)
    $security = New-AdminOnlySecurity (New-Object Security.AccessControl.FileSecurity)
    $rights = [Security.AccessControl.FileSystemRights]'Write, ReadPermissions'
    $stream = New-Object IO.FileStream($Path, [IO.FileMode]::CreateNew, $rights, [IO.FileShare]::None, 4096, [IO.FileOptions]::None, $security)
    try {
        try {
            if (-not (Test-AdminOnly $stream)) { throw "The disk that holds $Path keeps no file permissions, so anyone could read it. Name a file on an NTFS disk." }
            $bytes = [Text.Encoding]::ASCII.GetBytes($Text)
            $stream.Write($bytes, 0, $bytes.Length)
        }
        finally { $stream.Dispose() }
    }
    catch {
        $problem = $_
        try { Remove-Item -LiteralPath $Path -Force -Confirm:$false }
        catch { Write-Warning "Delete $Path, as it isn't finished. $($_.Exception.Message)" }
        throw $problem
    }
}

function Read-SecretFile {
    # Takes a file this script wrote and nobody else could have changed, checked and read through one handle.
    param([string]$Path)
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        if (-not (Test-AdminOnly $stream)) { throw "$Path can be opened by more than administrators, so its password may not be secret. Write a new one with -Rotate." }
        $reader = New-Object IO.StreamReader($stream)
        $text = $reader.ReadToEnd().Trim()
    }
    finally { $stream.Dispose() }
    if ($text -cnotmatch '\A[A-Za-z0-9]{64}\z') { throw "$Path isn't a password file this script wrote with -Rotate." }
    return $text
}

function Get-KerberosKey {
    # The AES-256 key Active Directory makes from a password (RFC 3962 section 4).
    param([string]$Secret, [string]$Salt, [int]$Rounds = 4096)
    $derive = New-Object Security.Cryptography.Rfc2898DeriveBytes([Text.Encoding]::UTF8.GetBytes($Secret), [Text.Encoding]::UTF8.GetBytes($Salt), $Rounds)
    $aes = [Security.Cryptography.Aes]::Create()
    try {
        $aes.Mode = [Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [Security.Cryptography.PaddingMode]::None
        $aes.Key = $derive.GetBytes(32)
        $aes.IV = New-Object byte[] 16
        # RFC 3961's 128-bit folding of "kerberos". With a block of zeros after it, CBC gives both halves of the key.
        [byte[]]$block = 0x6b, 0x65, 0x72, 0x62, 0x65, 0x72, 0x6f, 0x73, 0x7b, 0x9b, 0x5b, 0x2b, 0x93, 0x13, 0x2b, 0x93
        $encryptor = $aes.CreateEncryptor()
        try { return , $encryptor.TransformFinalBlock($block + (New-Object byte[] 16), 0, 32) }
        finally { $encryptor.Dispose() }
    }
    finally {
        $aes.Dispose()
        $derive.Dispose()
    }
}

function Get-CheckValue {
    # Tells two keys apart and gives neither away. A collector logs the same 8 digits for the key it made.
    param([byte[]]$Key)
    $hmac = New-Object Security.Cryptography.HMACSHA384(, $Key)
    try { $hash = $hmac.ComputeHash([Text.Encoding]::ASCII.GetBytes('collector kerberos key check v1')) }
    finally { $hmac.Dispose() }
    return ([BitConverter]::ToString($hash, 0, 4) -replace '-').ToLowerInvariant()
}

function Get-NameOwner {
    # Every account in the forest with this SPN. Active Directory gives no ticket for one held twice.
    param([string]$Spn)
    $catalog = "$((Get-ADDomainController -Discover -Service GlobalCatalog).HostName):3268"
    $found = @(Get-ADObject -Server $server -LDAPFilter "(servicePrincipalName=$Spn)" -Properties sAMAccountName)
    $found += @(Get-ADObject -Server $catalog -SearchBase '' -LDAPFilter "(servicePrincipalName=$Spn)" -Properties sAMAccountName)
    $found | Sort-Object -Property DistinguishedName -Unique
}

function Assert-FreeName {
    # By distinguished name, as another domain can have an account of the same name.
    param([string[]]$Spn, [string]$Own = '')
    foreach ($name in $Spn) {
        foreach ($owner in @(Get-NameOwner -Spn $name | Where-Object { $_.DistinguishedName -ne $Own })) {
            throw "$name is already registered to $($owner.DistinguishedName). Remove it there first, with setspn -D."
        }
    }
}

function Get-OwnAccount {
    param([switch]$OrKeytab)
    $found = Get-ADUser -Server $server -Filter "sAMAccountName -eq '$AccountName'" -Properties $AccountProperties
    if (-not $found) { throw "There is no account named $AccountName." }
    if ($OrKeytab -and "$($found.Description)".StartsWith($KeytabMark)) { return $found }
    if (-not "$($found.Description)".StartsWith($Mark)) { throw "$AccountName wasn't made by this script$(if (-not $OrKeytab) { ' with -PasswordFile' }), going by its description, so it is left alone." }
    return $found
}

function Get-Setting {
    # What the collector's admin types in. The salt is Microsoft's documented one for a user account, [MS-KILE] 3.1.1.2.
    param([string]$Name, [string]$Secret, [string[]]$Spn)
    $salt = $realm + $Name
    [pscustomobject]@{
        Realm        = $realm
        Account      = $Name
        Salt         = $salt
        CheckValue   = if ($Secret) { Get-CheckValue -Key (Get-KerberosKey -Secret $Secret -Salt $salt) } else { $null }
        Note         = if ($Secret) { "Keep CheckValue with the collector's settings. -Check can't show it again." } else { $null }
        Names        = $Spn
        Hosts        = "*.$($domain.DNSRoot.ToLowerInvariant())"
        PasswordFile = $PasswordFile
    }
}

function New-Check {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Builds a result object.')]
    param([string]$Check, [ValidateSet('Pass', 'Warn', 'Fail')][string]$Result, [string]$Detail)
    [pscustomobject]@{ Check = $Check; Result = $Result; Detail = $Detail }
}

function Get-TicketLifetime {
    # The longest a host can use a ticket it already has, in minutes, by any policy linked to the domain. 0 is for ever.
    $default = '{31B2F340-016D-11D2-945F-00C04FB984F9}'
    $linked = @($domain.LinkedGroupPolicyObjects | ForEach-Object { [regex]::Match("$_", '\{[0-9A-Fa-f-]{36}\}').Value } | Where-Object { $_ })
    $ages = @(foreach ($id in @($default) + $linked) {
            $path = "\\$($domain.DNSRoot)\SYSVOL\$($domain.DNSRoot)\Policies\$id\MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf"
            try { $text = @(Get-Content -LiteralPath $path -ErrorAction Stop) -join "`n" }
            catch [Management.Automation.ItemNotFoundException] {
                # A policy with no security settings has no such file. The default one always has.
                if ($id -eq $default) { throw }
                continue
            }
            $age = [regex]::Match($text, '(?m)^\s*MaxServiceAge\s*=\s*(\d+)')
            if ($age.Success) { [int]$age.Groups[1].Value }
            # Windows' own, where the default policy sets none.
            elseif ($id -eq $default) { 600 }
        })
    if ($ages -contains 0) { return 0 }
    return [int]($ages | Measure-Object -Maximum).Maximum
}

function Test-PasswordCopy {
    # pwdLastSet replicates with the password. It is when the password was set, never when a domain controller got it.
    param([object]$Account)
    $set = @{}
    $unread = @()
    foreach ($controller in @(Get-ADDomainController -Server $server -Filter *)) {
        $name = "$($controller.HostName)"
        try { $set[$name] = [long](Get-ADUser -Server $name -Identity $Account.DistinguishedName -Properties pwdLastSet).pwdLastSet }
        catch { $unread += "$name ($($_.Exception.Message))" }
    }
    $newest = $set.Values | Sort-Object -Descending | Select-Object -First 1
    $behind = @($set.Keys | Where-Object { $set[$_] -ne $newest } | Sort-Object)
    if ($unread) { return New-Check 'Password copies' Warn "Couldn't read the account on $($unread -join ', '). Keep the password before this one until every domain controller answers." }
    if ($behind) { return New-Check 'Password copies' Warn "$($behind -join ', ') not on the newest password yet. Keep the one before it, and run this again later." }
    try { $minutes = Get-TicketLifetime }
    catch { return New-Check 'Password copies' Warn "Every domain controller has the newest password, but how long tickets last can't be read from the domain's policies. Keep the password before it until every host has restarted. $($_.Exception.Message)" }
    if (-not $minutes) { return New-Check 'Password copies' Warn 'Every domain controller has the newest password, but a policy lets tickets last for ever (MaxServiceAge = 0). Keep the password before it until every host has restarted.' }
    # Any ticket under the password before this one was given out before now. Five minutes covers clocks that differ.
    $after = (Get-Date).AddMinutes($minutes + 5).ToString('yyyy-MM-dd HH:mm')
    $where = if ($set.Count -eq 1) { 'the one domain controller' } else { "$($set.Count) domain controllers" }
    New-Check 'Password copies' Pass "The same on $where, set $([datetime]::FromFileTimeUtc($newest).ToLocalTime().ToString('yyyy-MM-dd HH:mm')). The password before it can go at $after, or at an earlier time this check gave for this same password. Tickets last $minutes minutes, the most any policy linked to the domain gives."
}

function Test-Identity {
    param([string[]]$Name)
    $account = Get-OwnAccount
    $sam = $account.sAMAccountName

    if (-not $account.Enabled) { New-Check 'Account' Fail "$sam is disabled" }
    elseif ($account.LockedOut) { New-Check 'Account' Fail "$sam is locked out" }
    else { New-Check 'Account' Pass "$sam is on" }

    if ($account.'msDS-SupportedEncryptionTypes' -eq 16) { New-Check 'Encryption' Pass 'AES-256 alone' }
    else { New-Check 'Encryption' Fail "msDS-SupportedEncryptionTypes is '$($account.'msDS-SupportedEncryptionTypes')', and 16 is AES-256 alone. Set-ADUser $sam -KerberosEncryptionType AES256" }

    if ($account.PasswordNotRequired) { New-Check 'Password' Warn "The account may have an empty password. Set-ADUser $sam -PasswordNotRequired `$false" }
    if (-not $account.PasswordNeverExpires) { New-Check 'Password' Warn 'It expires, and hosts stop sending when it does' }
    if ($account.PasswordNeverExpires -and -not $account.PasswordNotRequired) { New-Check 'Password' Pass 'Never expires' }
    Test-PasswordCopy -Account $account

    $made = $account.Description.Substring($Mark.Length)
    if ($made -cne $sam) { New-Check 'Salt' Warn "The account was named $made when its password was set, so the salt is $realm$made until -Rotate -Apply." }
    if ($account.userPrincipalName) { New-Check 'Salt' Warn "The account has the userPrincipalName $($account.userPrincipalName), which can change the salt. This script sets none." }
    if ($made -ceq $sam -and -not $account.userPrincipalName) { New-Check 'Salt' Pass "$realm$sam" }

    $registered = @($account.servicePrincipalName)
    foreach ($fqdn in $Name) {
        $spn = "http/$fqdn"
        $others = @(Get-NameOwner -Spn $spn | Where-Object { $_.DistinguishedName -ne $account.DistinguishedName })
        if ($registered -notcontains $spn) { New-Check "Name $spn" Fail "Not on $sam. Set-ADUser $sam -ServicePrincipalNames @{ Add = '$spn' }" }
        elseif ($others) { New-Check "Name $spn" Fail "Also on $(@($others.DistinguishedName) -join ', '), so Active Directory gives no ticket for it" }
        else { New-Check "Name $spn" Pass "On $sam alone" }

        $records = @(Resolve-DnsName -Name $fqdn -Type A -ErrorAction SilentlyContinue)
        if (-not @($records | Where-Object { $_.Type -eq 'A' })) { New-Check "DNS $fqdn" Fail 'It does not resolve' }
        elseif (@($records | Where-Object { $_.Type -eq 'CNAME' })) { New-Check "DNS $fqdn" Warn 'It is a CNAME. A host may ask for a ticket to the name it points at, so use an A record.' }
        else { New-Check "DNS $fqdn" Pass 'An A record' }

        $ErrorActionPreference = 'Continue'
        $output = @(& klist.exe get $spn 2>&1 | ForEach-Object { "$_" }) -join "`n"
        $ErrorActionPreference = 'Stop'
        # Found by the name, as klist translates its labels.
        $ticket = @($output -split '(?m)^#\d+>' | Where-Object { $_ -match "$([regex]::Escape($spn))\s*@" })
        if (-not $ticket) { New-Check "Ticket $spn" Fail "Active Directory gave this session none:`n$output" }
        # The line after the name has the ticket's type. A later one has the session key's.
        elseif ($ticket[0] -match "$([regex]::Escape($spn))\s*@[^\n]*\n[^\n]*AES-256-CTS-HMAC-SHA1-96") { New-Check "Ticket $spn" Pass 'AES-256' }
        else { New-Check "Ticket $spn" Fail "Not AES-256. Run klist purge, then this again:`n$($ticket[0].Trim())" }
    }
    $extra = @($registered | Where-Object { $_ -and $_ -notin @($Name | ForEach-Object { "http/$_" }) })
    if ($extra) { New-Check 'Other names' Warn "$($extra -join ', '). Another service on this account shares the collector's key." }

    $rights = @(Get-Right -Account $account)
    if ($rights) { New-Check 'Rights' Warn "It needs none, and has $($rights -join ', ')" }
    elseif (-not $account.AccountNotDelegated) { New-Check 'Rights' Warn "It isn't marked as not to be delegated. Set-ADUser $sam -AccountNotDelegated `$true" }
    else { New-Check 'Rights' Pass 'No groups but Domain Users, and no delegation' }

    $quota = (Get-ADObject -Server $server -Identity $domain.DistinguishedName -Properties 'ms-DS-MachineAccountQuota').'ms-DS-MachineAccountQuota'
    if ($quota -gt 0) { New-Check 'Computer accounts' Warn "Any user may join $quota computers to the domain (ms-DS-MachineAccountQuota), and each can then send events as itself" }
    else { New-Check 'Computer accounts' Pass 'Only those allowed to can join a computer to the domain' }
}

function Get-Right {
    param([object]$Account)
    foreach ($group in @($Account.MemberOf | Where-Object { $_ })) { "the group $group" }
    if ($Account.TrustedForDelegation -or $Account.TrustedToAuthForDelegation -or @($Account.'msDS-AllowedToDelegateTo' | Where-Object { $_ })) { 'delegation' }
}

# Resolved against PowerShell's location, and checked before anything in AD changes.
foreach ($output in @(if ($PSCmdlet.ParameterSetName -eq 'Keytab') { 'KeytabPath' } elseif ($PasswordFile) { 'PasswordFile' })) {
    $path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath((Get-Variable -Name $output -ValueOnly))
    $root = [IO.Path]::GetPathRoot($path)
    if ($root -like '\\*' -or (New-Object IO.DriveInfo($root)).DriveType -eq 'Network') { throw "$path is on another computer, and the secret in it would cross the network. Name a file on one of this computer's disks." }
    if (Test-Path -LiteralPath $path -PathType Container) { throw "$path is a folder. Name a file in it." }
    if (-not (Test-Path -LiteralPath (Split-Path -Parent $path) -PathType Container)) { throw "The folder for $path does not exist." }
    Set-Variable -Name $output -Value $path -WhatIf:$false -Confirm:$false
}
if ($PasswordFile -and -not $Apply -and (Test-Path -LiteralPath $PasswordFile)) { throw "$PasswordFile exists. Name a new file, as this one may hold a password in use." }

if ($CollectorFqdn) { $CollectorFqdn = @($CollectorFqdn | ForEach-Object { $_.ToLowerInvariant() } | Select-Object -Unique) }
if ($PSCmdlet.ParameterSetName -eq 'Keytab' -and $CollectorFqdn.Count -gt 1) { throw 'A keytab is for one collector. Give one name, or use -PasswordFile.' }

if ($PSCmdlet.ParameterSetName -in 'Keytab', 'Password', 'Rotate' -and -not $WhatIfPreference -and -not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this from an elevated session, as only administrators can open the file it writes. Nothing has changed.' }
if ($PSCmdlet.ParameterSetName -eq 'Keytab' -and -not (Get-Command -Name ktpass.exe -ErrorAction SilentlyContinue)) { throw 'This needs ktpass.exe. Server: Install-WindowsFeature RSAT-ADDS-Tools. Windows 10 or 11: Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0' }
if (-not (Get-Command -Name Get-ADDomain -ErrorAction SilentlyContinue)) { throw 'This needs the ActiveDirectory module. Server: Install-WindowsFeature RSAT-AD-PowerShell. Windows 10 or 11: Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0' }
$domain = Get-ADDomain
$server = $domain.PDCEmulator
$realm = $domain.DNSRoot.ToUpperInvariant()
if (-not $OrganizationalUnit) { $OrganizationalUnit = "CN=Users,$($domain.DistinguishedName)" }
$httpSpns = @($CollectorFqdn | Where-Object { $_ } | ForEach-Object { "http/$_" })

if ($PSCmdlet.ParameterSetName -eq 'Check') { return Test-Identity -Name $CollectorFqdn }

if ($PSCmdlet.ParameterSetName -eq 'Remove') {
    if (-not $Uninstall) { throw '-Uninstall:$false asks for nothing. Leave it out to make an account.' }
    $account = Get-OwnAccount -OrKeytab
    # ktpass gives a keytab's account the host/ name too.
    $served = $httpSpns + @(if ("$($account.Description)".StartsWith($KeytabMark)) { $CollectorFqdn | ForEach-Object { "host/$_" } })
    $keep = @($account.servicePrincipalName | Where-Object { $_ -and $_ -notin $served }) + @(Get-Right -Account $account)
    if ($keep) { throw "$AccountName also has $($keep -join ', '), so something else may use it. Take those off first, or name every collector it serves with -CollectorFqdn." }
    if (-not $PSCmdlet.ShouldProcess($account.DistinguishedName, 'Delete the account')) { return }
    if (-not $PSBoundParameters.ContainsKey('Confirm') -and $ConfirmPreference -ne 'None' -and -not $PSCmdlet.ShouldContinue("Delete $($account.DistinguishedName)? Hosts can't sign in to $($httpSpns -join ', ') after that.", 'Delete the account')) { return }
    Remove-ADUser -Server $server -Identity $account.DistinguishedName -Confirm:$false
    return [pscustomobject]@{ Account = $AccountName; Action = 'Removed' }
}

if ($PSCmdlet.ParameterSetName -eq 'Rotate') {
    $account = Get-OwnAccount
    if ($account.userPrincipalName) { throw "$AccountName has the userPrincipalName $($account.userPrincipalName), which can change the salt of a new password. Clear it first: Set-ADUser $AccountName -Clear userPrincipalName" }
    $names = @($account.servicePrincipalName)
    if (-not $Apply) {
        if (-not $PSCmdlet.ShouldProcess($PasswordFile, 'Write a new password')) { return Get-Setting -Name $account.sAMAccountName -Spn $names }
        $secret = Get-RandomSecret
        $setting = Get-Setting -Name $account.sAMAccountName -Secret $secret -Spn $names
        Write-SecretFile -Path $PasswordFile -Text $secret
        return $setting
    }
    $secret = Read-SecretFile -Path $PasswordFile
    if (-not $PSCmdlet.ShouldProcess($AccountName, "Set the password in $PasswordFile")) { return Get-Setting -Name $account.sAMAccountName -Spn $names }
    Set-ADAccountPassword -Server $server -Identity $account.DistinguishedName -Reset -NewPassword (Get-SecureText $secret)
    Set-ADUser -Server $server -Identity $account.DistinguishedName -Description ($Mark + $account.sAMAccountName)
    return Get-Setting -Name $account.sAMAccountName -Secret $secret -Spn $names
}

foreach ($fqdn in $CollectorFqdn) {
    if (-not @(Resolve-DnsName -Name $fqdn -Type A -ErrorAction SilentlyContinue | Where-Object { $_.Type -eq 'A' })) { Write-Warning "$fqdn has no A record. Hosts find the collector by this name, and Kerberos needs it." }
}

if ($PSCmdlet.ParameterSetName -eq 'Password') {
    $account = Get-ADUser -Server $server -Filter "sAMAccountName -eq '$AccountName'" -Properties Description
    if ($account -and "$($account.Description)".StartsWith($KeytabMark)) { throw "$AccountName has a keytab. To move its collector to a password, delete the account with -Uninstall, then run this again. Hosts can't sign in until the collector has the password." }
    if ($account) { throw "$AccountName exists. Change its password with -Rotate, or name another with -AccountName." }
    Assert-FreeName -Spn $httpSpns
    foreach ($fqdn in $CollectorFqdn) {
        # A Linux host joined to the domain has host/ as well, so this can only warn.
        foreach ($owner in @(Get-NameOwner -Spn "host/$fqdn")) { Write-Warning "$fqdn is the computer $($owner.DistinguishedName). Tickets for http/$fqdn go to $AccountName from now on, so PowerShell remoting to that computer over Kerberos stops if it runs Windows." }
    }
    if (-not $PSCmdlet.ShouldProcess($AccountName, "Create the account with $($httpSpns -join ', ') and write its password to $PasswordFile")) { return Get-Setting -Name $AccountName -Spn $httpSpns }
    $secret = Get-RandomSecret
    # Before the account, as .NET makes no key from a salt under 8 bytes.
    $setting = Get-Setting -Name $AccountName -Secret $secret -Spn $httpSpns
    Write-SecretFile -Path $PasswordFile -Text $secret
    $made = $null
    try {
        # Off until it has its encryption type and its password.
        $made = New-ADUser -Server $server -Name $AccountName -SamAccountName $AccountName -Path $OrganizationalUnit -Description ($Mark + $AccountName) `
            -Enabled $false -KerberosEncryptionType AES256 -PasswordNeverExpires $true -CannotChangePassword $true -AccountNotDelegated $true -PassThru
        Set-ADAccountPassword -Server $server -Identity $made.DistinguishedName -Reset -NewPassword (Get-SecureText $secret)
        Set-ADUser -Server $server -Identity $made.DistinguishedName -PasswordNotRequired $false -ServicePrincipalNames @{ Add = $httpSpns }
        Enable-ADAccount -Server $server -Identity $made.DistinguishedName
    }
    catch {
        $problem = $_
        try { if ($made) { Remove-ADUser -Server $server -Identity $made.DistinguishedName -Confirm:$false } }
        catch { Write-Warning "$($made.DistinguishedName) is left there. Delete it before another run. $($_.Exception.Message)" }
        try { Remove-Item -LiteralPath $PasswordFile -Force -Confirm:$false }
        catch { Write-Warning "Delete $PasswordFile, as its password isn't in use. $($_.Exception.Message)" }
        throw $problem
    }
    return $setting
}

$hostSpn = "host/$($CollectorFqdn[0])"
$httpSpn = $httpSpns[0]
$principal = "$hostSpn@$realm"
$account = Get-ADUser -Server $server -Filter "sAMAccountName -eq '$AccountName'" -Properties $AccountProperties
if ($account) {
    if ("$($account.Description)".StartsWith($Mark)) { throw "$AccountName was made with -PasswordFile. A keytab would change its password, so name another account with -AccountName." }
    if (-not "$($account.Description)".StartsWith($KeytabMark)) { throw "$AccountName exists, and this script didn't make it, going by its description. A keytab would change its password, so name another account with -AccountName. If this one is the collector's, run Set-ADUser $AccountName -Description '$KeytabMark$($CollectorFqdn[0])' first." }
    $served = $account.Description.Substring($KeytabMark.Length)
    if ($served -ne $CollectorFqdn[0]) { throw "$AccountName is for the collector $served, and a new keytab would stop that one's. Name another account with -AccountName." }
    $rights = @(Get-Right -Account $account)
    if ($rights) { throw "$AccountName has $($rights -join ', '), and the keytab's holder would have it too. Take that off first." }
}
Assert-FreeName -Spn $hostSpn, $httpSpn -Own $(if ($account) { $account.DistinguishedName })
if (-not $WhatIfPreference) {
    # Fails on a disk that keeps no permissions, before anything in AD changes.
    $probe = "$KeytabPath.$([guid]::NewGuid().ToString('N'))"
    Write-SecretFile -Path $probe -Text ''
    Remove-Item -LiteralPath $probe -Force -Confirm:$false
}
if (-not $account -and $PSCmdlet.ShouldProcess($AccountName, 'Create service account')) {
    # ktpass replaces this password straight after.
    New-ADUser -Server $server -Name $AccountName -SamAccountName $AccountName -Path $OrganizationalUnit `
        -Description ($KeytabMark + $CollectorFqdn[0]) -AccountNotDelegated $true -AccountPassword (Get-SecureText (Get-RandomSecret)) `
        -Enabled $true -PasswordNeverExpires $true -CannotChangePassword $true
}
if ($PSCmdlet.ShouldProcess($AccountName, 'Allow AES-256 only')) {
    # The keytab has an AES-256 key alone, so a ticket of any other type can't be decrypted.
    Set-ADUser -Server $server -Identity $AccountName -KerberosEncryptionType AES256
}

if ($PSCmdlet.ShouldProcess($principal, "Map to $AccountName and write $KeytabPath")) {
    # ktpass gives the keytab its folder's permissions, so it writes into a new folder no one else can open.
    $target = $KeytabPath
    $stage = Join-Path (Split-Path -Parent $target) ".hyperi-keytab-$([guid]::NewGuid().ToString('N'))"
    $folderSecurity = New-AdminOnlySecurity (New-Object Security.AccessControl.DirectorySecurity) 'ContainerInherit, ObjectInherit'
    [void][IO.Directory]::CreateDirectory($stage, $folderSecurity)
    try {
        $staged = Join-Path $stage 'hosts-wec.keytab'
        $ErrorActionPreference = 'Continue'
        # ktpass prints the key. It goes before a cmdlet sees it, as PowerShell can log what a cmdlet is given.
        $output = @(& ktpass.exe /princ $principal /mapuser $AccountName '+rndPass' /crypto AES256-SHA1 /ptype KRB5_NT_PRINCIPAL '+Answer' /target $server /out $staged 2>&1) -replace '0x[0-9A-Fa-f]{32,}', '(key)'
        $exit = $LASTEXITCODE
        $ErrorActionPreference = 'Stop'
        if ($exit -ne 0 -or -not (Test-Path -LiteralPath $staged)) { throw "ktpass exited $exit`n$($output -join "`n")" }
        Set-Acl -LiteralPath $staged -AclObject (New-AdminOnlySecurity (New-Object Security.AccessControl.FileSecurity))
        # A file someone else left at the path keeps its owner, so it is replaced, never written over.
        if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target -Force -Confirm:$false }
        # Move-Item would move it into a folder of that name, which can be a link another user made.
        [IO.File]::Move($staged, $target)
    }
    finally { Remove-Item -LiteralPath $stage -Recurse -Force -Confirm:$false -ErrorAction SilentlyContinue }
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
