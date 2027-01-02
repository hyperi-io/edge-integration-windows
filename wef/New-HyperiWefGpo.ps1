<#
.SYNOPSIS
Create the HyperI audit policy GPO, WEF client GPO and TLS check GPO, unlinked.

.DESCRIPTION
"<Prefix> audit policy" applies hyperi-windows-audit-policy.csv, forces
subcategory audit settings over the legacy categories, and runs
Set-HyperiRunKeyAudit.ps1 at startup to audit writes to the Run keys. "<Prefix> WEF client"
points hosts at the subscription manager, adds NETWORK SERVICE to Event Log
Readers so WinRM can read the Security and Sysmon logs, and sets WinRM to
start automatically and starts it. It runs Set-HyperiWefHost.ps1 at startup, which turns on
the DriverFrameworks-UserMode, LSA and TaskScheduler Operational logs the subscription reads and
lets Event Log Readers read the SMBClient and SMBServer Audit logs. Hosts pick up the group
change and the logs at their next restart. No GPO opens a listener or a firewall port:
the client connects out.

tls-check in -Profiles adds "<Prefix> TLS check", which runs Install-HyperiTlsCheck.ps1
at startup to book the hourly TLS check. With no -SubscriptionManager it is the
only GPO made.

To leave, unlink these GPOs, then make one with -RemoveFromHosts and link that in their place.
Windows takes a policy's own registry values off a host by itself. The rest stays there until
something removes it.

Hosts that need other settings get GPOs of their own: run it again with another -Prefix
and -Profiles, and link those to their OU.

Link them with New-GPLink once they have been checked. Run on a host with the
GroupPolicy and ActiveDirectory modules, as a user who can create GPOs.

A second run changes only what differs. Each GPO's comment holds a mark of what
this script put in it, so a GPO of the same name without one, or edited since,
is reported and left alone until -UpdateLinked. So is one that is linked, as its
hosts take a change at their next refresh. An unlinked one is updated in place.

.PARAMETER SubscriptionManager
The subscription manager setting, for example
Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60
Give several and each host sends all its events to every one of them.

.PARAMETER Prefix
The start of each GPO name.

.PARAMETER Profiles
The same list the other installers take. The policies are the same at each level, but for
script blocks. compliance adds the audit settings the DISA STIGs and CIS benchmarks ask for and
no event list reads. tls-check adds the TLS check's GPO.

.PARAMETER LeaveOut
Profiles to leave out whatever names them.

.PARAMETER ScriptBlocks
true or false: whether PowerShell logs the text of every script block (event 4104). A script
can hold a password. Left out, it is on with high, jump, sshd or rd-gateway in -Profiles.

.PARAMETER CommandLines
true or false: whether Windows' own program start event (4688) holds the command line, for hosts
without Sysmon. A command line can hold a password. Left out, a host keeps its own setting.

.PARAMETER FileAudit
Have hosts log each read of the login files in people's profiles and each change to the hosts file,
OpenSSH's administrators_authorized_keys and PowerShell's profiles for all users (event 4663), for developers'
machines. The audit policy GPO turns on File System auditing and runs Set-HyperiFileAudit.ps1
at startup. Collectors need developer in -Profiles or -ProfileGroups to be sent the events.
A large Windows update then adds about 140 MB to a host's Security log.

.PARAMETER AuditReplication
Also add an audit entry to the domain root for the directory replication
rights, which DCSync (event 4662) needs to be logged. This changes the domain
itself at once, whatever the GPOs are linked to. -RemoveDomainAudit undoes it.
On its own it does this alone and creates no GPO.

.PARAMETER AuditDirectoryChanges
Also add the domain-root audit entries that directory change events (5136,
5137, 5139, 5141) need: Everyone, Success, write, create and delete rights on
descendant user, group, computer and managed service account objects, as
Microsoft Defender for Identity sets up. This changes the domain itself at once,
whatever the GPOs are linked to. -RemoveDomainAudit undoes it. On its own it
does this alone and creates no GPO.

.PARAMETER RemoveDomainAudit
Take away the audit entries -AuditReplication, -AuditDirectoryChanges or both
added, and do nothing else. Leave them where Microsoft Defender for Identity
runs, as it needs the same ones. Windows joins an entry of your own to these where
it covers fewer rights on the same objects, and it goes with them.

.PARAMETER DomainControllerReaders
Also add NETWORK SERVICE to the domain's built-in Event Log Readers group,
which domain controllers use because they have no local groups. It is live on
every DC at its next WinRM restart, before any GPO is linked. On its own it
does this alone and creates no GPO. With -Uninstall it takes NETWORK SERVICE out again.

.PARAMETER SecurityLogSizeMB
The least each host's Security log may hold while the collector is away. The WEF client GPO's
startup script sets it, and a larger log stays as it is. 0 leaves each host its own size.

.PARAMETER PowerShellLogSizeMB
The same for PowerShell's Operational log, set where script blocks are on.

.PARAMETER UpdateLinked
Also update a GPO that is linked, or that someone edited, to what this run asks for.

.PARAMETER RemoveFromHosts
Make "<Prefix> removal" and nothing else. At startup it removes the TLS check, and the audit entries on the
Run keys and files, puts each log back as it was, has Windows audit what it does as shipped where nothing else sets that,
and takes NETWORK SERVICE out of Event Log Readers, whoever put it in. Link it once the other
GPOs are unlinked, and take it away once every host has restarted. A host keeps the TLS check's records.
With tls-check in -Profiles it removes that check alone.

.PARAMETER Purge
With -RemoveFromHosts, remove the TLS check's log and its records too.

.PARAMETER Uninstall
Delete the GPOs of this -Prefix that this script made. It deletes none while one of them is
linked in this domain or its sites, and can't see a link in another domain. One that somebody has
edited since stays, and the output names it. With -AuditReplication,
-AuditDirectoryChanges or -DomainControllerReaders it undoes those in the domain too.

.PARAMETER TlsCheckProfile
The built-in profile the TLS check uses, cnsa2 or cnsa2-strict.

.PARAMETER TlsCheckProfilePath
A profile of your own as JSON, in place of -TlsCheckProfile.

.PARAMETER SkipPreflight
Skip Test-HyperiWefSetup.ps1 -Stage Preflight, to stage before the collector is reachable.

.EXAMPLE
.\New-HyperiWefGpo.ps1 -SubscriptionManager 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60' -AuditReplication

.EXAMPLE
.\New-HyperiWefGpo.ps1 -RemoveDomainAudit -AuditReplication -AuditDirectoryChanges

.EXAMPLE
.\New-HyperiWefGpo.ps1 -Profiles tls-check -TlsCheckProfile cnsa2-strict

.NOTES
A PowerShell port of the security GPO and WEC client GPO screens of the C# WEF wizard in DFE/XDR 2.1
(https://github.com/hyperi-io/edge-wef-wizard). Unlike the wizard, it never links the GPOs.
Why: docs/architecture.md.
#>
#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Tls')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Wef')]
    [ValidatePattern('^Server=https?://')]
    [string[]]$SubscriptionManager,

    [string]$Prefix = 'HyperI',

    [Parameter(ParameterSetName = 'Wef')]
    [Parameter(ParameterSetName = 'Tls')]
    [Parameter(ParameterSetName = 'Hosts')]
    [string[]]$Profiles = @(),

    [Parameter(ParameterSetName = 'Wef')]
    [Parameter(ParameterSetName = 'Tls')]
    [string[]]$LeaveOut = @(),

    [Parameter(ParameterSetName = 'Wef')]
    [ValidateSet('true', 'false')]
    [string]$ScriptBlocks,

    [Parameter(ParameterSetName = 'Wef')]
    [ValidateSet('true', 'false')]
    [string]$CommandLines,

    [Parameter(ParameterSetName = 'Wef')]
    [switch]$FileAudit,

    [switch]$AuditReplication,

    [switch]$AuditDirectoryChanges,

    [Parameter(Mandatory, ParameterSetName = 'Remove')]
    [switch]$RemoveDomainAudit,

    [Parameter(ParameterSetName = 'Wef')]
    [Parameter(ParameterSetName = 'Tls')]
    [Parameter(ParameterSetName = 'Uninstall')]
    [switch]$DomainControllerReaders,

    [Parameter(ParameterSetName = 'Wef')]
    [ValidateScript({ $_ -eq 0 -or ($_ -ge 20 -and $_ -le 2097151) })]
    [int]$SecurityLogSizeMB = 192,

    [Parameter(ParameterSetName = 'Wef')]
    [ValidateRange(1, 4095)]
    [int]$PowerShellLogSizeMB = 64,

    [ValidatePattern('^[a-z0-9][a-z0-9-]{0,62}$')]
    [string]$TlsCheckProfile = 'cnsa2',

    [string]$TlsCheckProfilePath,

    [Parameter(ParameterSetName = 'Wef')]
    [switch]$SkipPreflight,

    [Parameter(ParameterSetName = 'Wef')]
    [Parameter(ParameterSetName = 'Tls')]
    [Parameter(ParameterSetName = 'Hosts')]
    [switch]$UpdateLinked,

    [Parameter(Mandatory, ParameterSetName = 'Hosts')]
    [switch]$RemoveFromHosts,

    [Parameter(ParameterSetName = 'Hosts')]
    [switch]$Purge,

    [Parameter(Mandatory, ParameterSetName = 'Uninstall')]
    [switch]$Uninstall
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

function Test-TlsProfile {
    # Throws where the check would reject a profile, in its own words. Its functions are loaded without running it.
    param([string]$Script, [string]$Lists, [string]$Path)
    $parts = [Management.Automation.Language.Parser]::ParseFile($Script, [ref]$null, [ref]$null).EndBlock.Statements | Where-Object {
        $_ -is [Management.Automation.Language.FunctionDefinitionAst] -or
        ($_ -is [Management.Automation.Language.AssignmentStatementAst] -and $_.Left.Extent.Text -cmatch '^\$[A-Z]')
    }
    . ([scriptblock]::Create(($parts | ForEach-Object { $_.Extent.Text }) -join "`n"))
    $shared = ConvertFrom-JsonText -Text ([IO.File]::ReadAllText($Lists))
    $own = try { ConvertFrom-JsonText -Text ([IO.File]::ReadAllText($Path)) } catch { $null }
    if ($own -isnot [Collections.IDictionary]) { throw 'it is not a JSON object' }
    [void](Read-Profile -Document $own -BuiltIn $shared['profiles'] -SharedNames $shared['names'])
}

function Get-Name {
    # powershell -File passes a,b as one text.
    param([string[]]$Value)
    @($Value -split ',' | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ })
}

function Get-AuditPolicy {
    # The audit policy's lines. A later file's line takes the place of the one with its GUID.
    param([string[]]$More)
    $lines = [ordered]@{}
    foreach ($file in @('hyperi-windows-audit-policy.csv') + @($More | Where-Object { $_ } | ForEach-Object { "hyperi-windows-audit-policy-$_.csv" })) {
        foreach ($line in Get-Content -LiteralPath (Join-Path $PSScriptRoot $file)) { if ($line) { $lines[($line -split ',')[3]] = $line } }
    }
    return @($lines.Values) -join "`r`n"
}

$wef = $PSCmdlet.ParameterSetName -eq 'Wef'
$repo = Split-Path $PSScriptRoot -Parent
$known = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'hyperi-profiles.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$levels = @($known.levels)
$names = $levels + @($known.profiles.PSObject.Properties | ForEach-Object { $_.Name })
$left = @(Get-Name $LeaveOut)
foreach ($one in @(Get-Name $Profiles) + $left) { if ($names -notcontains $one) { throw "$one is no profile. docs/wef-servers.md lists the names." } }
foreach ($one in $left) { if ($levels -contains $one) { throw '-LeaveOut takes no level. Name a lower one in -Profiles.' } }
$asked = @(Get-Name $Profiles | Where-Object { $left -notcontains $_ })
$TlsCheck = $asked -contains 'tls-check' -and -not $RemoveFromHosts
if ($RemoveFromHosts -and $asked -and "$asked" -ne 'tls-check') { throw '-RemoveFromHosts takes nothing but tls-check in -Profiles.' }
# These send every script block, so PowerShell has to write them.
$writesScripts = 'high', 'jump', 'sshd', 'rd-gateway'
$scripts = if ($ScriptBlocks) { $ScriptBlocks -eq 'true' } else { [bool]@($asked | Where-Object { $writesScripts -contains $_ }).Count }
if ($wef) { foreach ($one in $asked | Where-Object { $levels + $writesScripts + 'tls-check', 'compliance' -notcontains $_ }) { Write-Warning "$one changes no group policy, so it is skipped." } }
$tlsFiles = [ordered]@{}
if ($TlsCheck) {
    foreach ($leaf in 'tls\Install-HyperiTlsCheck.ps1', 'tls\Invoke-HyperiTlsCheck.ps1', 'shared\compliance\compliance.json') { $tlsFiles[(Split-Path $leaf -Leaf)] = (Resolve-Path -LiteralPath (Join-Path $repo $leaf)).ProviderPath }
    # A mistake here would otherwise show up as a failed startup script on every host.
    if ($TlsCheckProfilePath) {
        $tlsFiles['profile.json'] = (Resolve-Path -LiteralPath $TlsCheckProfilePath).ProviderPath
        try { Test-TlsProfile -Script $tlsFiles['Invoke-HyperiTlsCheck.ps1'] -Lists $tlsFiles['compliance.json'] -Path $tlsFiles['profile.json'] }
        catch { throw "$TlsCheckProfilePath can't be used: $($_.Exception.Message)" }
    }
    else {
        $builtIn = @((ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($tlsFiles['compliance.json']))).profiles.PSObject.Properties | ForEach-Object { $_.Name })
        if ($builtIn -cnotcontains $TlsCheckProfile) { throw "No built-in profile is named $TlsCheckProfile. There is $($builtIn -join ' and ')." }
    }
}
elseif ($PSBoundParameters.ContainsKey('TlsCheckProfile') -or $PSBoundParameters.ContainsKey('TlsCheckProfilePath')) { throw '-TlsCheckProfile and -TlsCheckProfilePath need tls-check in -Profiles.' }
elseif ($RemoveFromHosts -and ($AuditReplication -or $AuditDirectoryChanges)) { throw '-RemoveFromHosts changes nothing in the domain. -RemoveDomainAudit or -Uninstall takes the -Audit switches.' }
elseif ($RemoveDomainAudit) { if (-not $AuditReplication -and -not $AuditDirectoryChanges) { throw '-RemoveDomainAudit needs -AuditReplication, -AuditDirectoryChanges or both.' } }
elseif (-not ($wef -or $Uninstall -or $RemoveFromHosts -or $DomainControllerReaders -or $AuditReplication -or $AuditDirectoryChanges)) { throw 'Give -SubscriptionManager for the audit and client GPOs, -Profiles tls-check for the TLS check GPO, or -DomainControllerReaders or an -Audit switch to change the domain alone.' }

if ($wef -and -not $SkipPreflight) {
    $checks = @(foreach ($manager in $SubscriptionManager) { & (Join-Path $PSScriptRoot 'Test-HyperiWefSetup.ps1') -Stage Preflight -SubscriptionManager $manager })
    $told = { param($Result) $checks | Where-Object { $_.Result -eq $Result } | ForEach-Object { "$($_.Check): $($_.Detail)" } | Select-Object -Unique }
    & $told 'Warn' | ForEach-Object { Write-Warning $_ }
    $failed = @(& $told 'Fail')
    if ($failed) { throw "Pre-flight failed, nothing changed:`n$($failed -join "`n")" }
}

# Client-side extension and editor GUID pairs, as gPCMachineExtensionNames lists them.
$SecurityExtension = '[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]'
$AuditExtension = '[{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}]'
$ScriptsExtension = '[{42B5FAAE-6536-11D2-AE5A-0000F87571E3}{40B6664F-4972-11D1-A7CA-0000F87571E3}]'
# Object classes whose changes Defender for Identity audits. A class the schema lacks is skipped.
$AuditedClasses = @('user', 'group', 'computer', 'msDS-GroupManagedServiceAccount', 'msDS-ManagedServiceAccount', 'msDS-DelegatedManagedServiceAccount', 'dnsNode')
$ServicesExtension = '[{91FBB303-0CD5-4055-BF42-E512A681B325}{CC5746A9-9B74-4BE6-AE2C-6BE21F01D18A}]'
$LocalGroupsExtension = '[{17D89FEC-5C44-4972-B12D-241CAEF74509}{79F92669-4224-476C-9C5C-6EFB4D87DF4A}]'
# DS-Replication-Get-Changes, -Get-Changes-All and -Get-Changes-In-Filtered-Set.
$ReplicationRights = @('1131f6aa-9c07-11d1-f79f-00c04fc2dcd2', '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2', '89e95b76-444d-4c62-991a-0facbeda640c')

$domain = Get-ADDomain
# One DC for every read and write, so the version read back is the one just written.
$server = $domain.PDCEmulator

function Get-GpoFolder {
    param($Gpo)
    return "\\$server\SYSVOL\$($domain.DNSRoot)\Policies\{$($Gpo.Id)}"
}

function Add-MachineSetting {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'The caller checks ShouldProcess.')]
    # Writes a machine-side policy file, then registers its extension and raises the computer version, as GPMC does.
    param($Gpo, [string]$RelativePath, [string]$Content, [string]$Encoding, [string[]]$Extensions)

    $folder = Get-GpoFolder -Gpo $Gpo
    $path = Join-Path $folder "Machine\$RelativePath"
    New-Item -ItemType Directory -Path (Split-Path $path) -Force | Out-Null
    # One closing line break: the Group Policy editor rejects an audit.csv that ends in a blank line.
    Set-Content -LiteralPath $path -Value ($Content.TrimEnd("`r", "`n") + "`r`n") -Encoding $Encoding -NoNewline

    $object = Get-ADObject -Server $server -Identity "CN={$($Gpo.Id)},CN=Policies,CN=System,$($domain.DistinguishedName)" -Properties gPCMachineExtensionNames, versionNumber
    $names = [string]$object.gPCMachineExtensionNames
    foreach ($extension in $Extensions) {
        if (-not $names.Contains($extension)) { $names += $extension }
    }
    $sorted = ([regex]::Matches($names, '\[[^\]]+\]') | ForEach-Object { $_.Value } | Sort-Object -Unique) -join ''
    $version = [int]$object.versionNumber + 1
    Set-ADObject -Server $server -Identity $object -Replace @{ gPCMachineExtensionNames = $sorted; versionNumber = $version }
    Set-Content -LiteralPath (Join-Path $folder 'GPT.INI') -Value "[General]`r`nVersion=$version" -Encoding ASCII
}

function Edit-DomainAudit {
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$Path, [object[]]$Rules, [string]$What)
    $acl = Get-Acl -Path $Path -Audit
    $before = $acl.GetSecurityDescriptorSddlForm('Audit')
    foreach ($rule in $Rules) { if ($undo) { $acl.RemoveAuditRuleSpecific($rule) } else { $acl.AddAuditRule($rule) } }
    $same = $acl.GetSecurityDescriptorSddlForm('Audit') -eq $before
    if (-not $same -and -not $PSCmdlet.ShouldProcess($Path, $What)) { return }
    if (-not $same) { Set-Acl -Path $Path -AclObject $acl }
    [pscustomobject]@{ DisplayName = "Audit entries on $($Path -replace '\AAD:\\')"; Id = $null; GpoStatus = $null; Action = $(if ($same) { 'Unchanged' } else { 'Updated' }) }
    if (-not $undo) { return }
    $left = @(foreach ($entry in $acl.GetAuditRules($true, $false, [Security.Principal.SecurityIdentifier])) {
            $Rules | Where-Object {
                $_.IdentityReference -eq $entry.IdentityReference -and $_.ObjectType -eq $entry.ObjectType -and $_.InheritedObjectType -eq $entry.InheritedObjectType -and
                $_.InheritanceType -eq $entry.InheritanceType -and ($_.AuditFlags -band $entry.AuditFlags) -and ($_.ActiveDirectoryRights -band $entry.ActiveDirectoryRights)
            }
        })
    # Windows joins entries that differ in their rights alone, and a joined one is left whole.
    if ($left) { Write-Warning "Left on $Path, as they cover more than this script adds: $($left.Count) audit entries. See Advanced Security Settings, Auditing." }
}

function Format-SecurityTemplate {
    param([string[]]$Sections)
    return (@('[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1') + $Sections) -join "`r`n"
}

function Get-Sha256 {
    param([byte[]]$Bytes)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Get-PlanMark {
    # What a GPO is to hold, as a short hash. A file's own path is left out, as it differs from one admin's machine to the next.
    param([object[]]$Plan)
    $lines = foreach ($setting in $Plan) { ($setting.Keys | Where-Object { $_ -ne 'Source' } | ForEach-Object { "$_=$($setting[$_])" }) -join "`n" }
    return (Get-Sha256 -Bytes ([Text.Encoding]::UTF8.GetBytes($lines -join "`n`n"))).Substring(0, 16)
}

function Get-GpoVersion {
    param($Gpo)
    return [int](Get-ADObject -Server $server -Identity "CN={$($Gpo.Id)},CN=Policies,CN=System,$($domain.DistinguishedName)" -Properties versionNumber).versionNumber
}

function Test-GpoEdited {
    # Whether the GPO is somebody else's, or was edited since. One this script left halfway has no version in its mark.
    param($Gpo)
    return "$($Gpo.Description)" -notlike "*$MadeBy" -and "$($Gpo.Description)" -notlike "*$MadeBy*, version $(Get-GpoVersion -Gpo $Gpo)."
}

function Get-GpoLink {
    # The domain, OUs and sites a GPO is linked to.
    param($Gpo)
    foreach ($base in $domain.DistinguishedName, "CN=Sites,$((Get-ADRootDSE -Server $server).configurationNamingContext)") {
        Get-ADObject -Server $server -SearchBase $base -LDAPFilter "(gPLink=*{$($Gpo.Id)}*)" | ForEach-Object { $_.DistinguishedName }
    }
}

function Set-GpoPlan {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'The caller checks ShouldProcess.')]
    param($Gpo, [object[]]$Plan, [string]$Comment, [bool]$Existing)
    # Without its mark until the end, so the next run finishes a GPO this one left halfway.
    $Gpo.Description = "$Comment $MadeBy"
    foreach ($setting in $Plan) {
        switch ($setting.Kind) {
            'File' {
                $content = $setting.Content.Replace('{changed}', (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')).Replace('{uid}', "{$([guid]::NewGuid().ToString().ToUpper())}").Replace('{folder}', "\\$($domain.DNSRoot)\SYSVOL\$($domain.DNSRoot)\Policies\{$($Gpo.Id)}")
                Add-MachineSetting -Gpo $Gpo -RelativePath $setting.Path -Content $content -Encoding $setting.Encoding -Extensions $setting.Extension
            }
            'Copy' {
                # Copied byte for byte, as the check compares the hash of its lists, and without the mark of a download.
                $target = Join-Path (Get-GpoFolder -Gpo $Gpo) "Machine\$($setting.Path)"
                New-Item -ItemType Directory -Path (Split-Path $target) -Force | Out-Null
                Copy-Item -LiteralPath $setting.Source -Destination $target
                Unblock-File -LiteralPath $target
            }
            'Policy' { Set-GPRegistryValue -Server $server -Guid $Gpo.Id -Key $setting.Key -ValueName $setting.Name -Type $setting.Type -Value $setting.Value | Out-Null }
        }
    }
    if ($Existing) {
        # What an earlier run set and this one doesn't, such as a second collector. Last, so a host that refreshes meanwhile always has a collector.
        $scripts = @($Plan | Where-Object { $_.Kind -ne 'Policy' } | ForEach-Object { Split-Path $_.Path -Leaf })
        Get-ChildItem -LiteralPath (Join-Path (Get-GpoFolder -Gpo $Gpo) 'Machine\Scripts\Startup') -File -ErrorAction SilentlyContinue | Where-Object { $scripts -notcontains $_.Name } | Remove-Item
        foreach ($key in $PolicyKeys) {
            $wanted = @($Plan | Where-Object { $_.Kind -eq 'Policy' -and $_.Key -eq $key } | ForEach-Object { $_.Name })
            # A key the GPO doesn't have is an argument error, and any other means that nothing was read.
            $there = @(try { Get-GPRegistryValue -Server $server -Guid $Gpo.Id -Key $key -ErrorAction Stop } catch [ArgumentException] { Write-Verbose "Nothing at $key`: $_" })
            # This run has just written there, so an empty answer is a failed read, and an old collector could stay unseen.
            if ($wanted -and -not $there) { throw "The values of '$($Gpo.DisplayName)' at $key can't be read back. Run this again." }
            foreach ($old in $there | Where-Object { $_.HasValue -and $wanted -notcontains $_.ValueName }) { Remove-GPRegistryValue -Server $server -Guid $Gpo.Id -Key $key -ValueName $old.ValueName | Out-Null }
        }
    }
    $Gpo.Description = "$Comment $MadeBy Contents $(Get-PlanMark -Plan $Plan), version $(Get-GpoVersion -Gpo $Gpo)."
}

$MadeBy = 'From edge-integration-windows.'
$ForwardingKey = 'HKLM\Software\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager'
$ScriptBlockKey = 'HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
$CommandLineKey = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
# Windows takes its value away with the policy, and the host's daily task then takes its audit entries off.
$FileAuditKey = 'HKLM\Software\Policies\HyperI\FileAudit'
$PolicyKeys = $ForwardingKey, $ScriptBlockKey, $CommandLineKey, $FileAuditKey
$auditName = "$Prefix audit policy"
$clientName = "$Prefix WEF client"
$tlsName = "$Prefix TLS check"
$removalName = "$Prefix removal"
# -Uninstall takes back what the other switches did to the domain.
$undo = $RemoveDomainAudit -or $Uninstall

if ($Uninstall) {
    $made = @(foreach ($name in $auditName, $clientName, $tlsName, $removalName) { Get-GPO -Server $server -Name $name -ErrorAction SilentlyContinue })
    $other = @($made | Where-Object { "$($_.Description)" -notlike "*$MadeBy*" } | ForEach-Object { "'$($_.DisplayName)' wasn't made by this script" })
    $linked = @(foreach ($gpo in $made) { Get-GpoLink -Gpo $gpo | ForEach-Object { "'$($gpo.DisplayName)' is linked to $_" } })
    if ($other -or $linked) { throw "Nothing was deleted:`n$(($other + $linked) -join "`n")" }
    foreach ($gpo in $made) {
        if (Test-GpoEdited -Gpo $gpo) {
            [pscustomobject]@{ DisplayName = $gpo.DisplayName; Id = $gpo.Id; Action = 'Unchanged. Somebody has edited it since, so it stays. Delete it in Group Policy Management' }
            continue
        }
        if (-not $PSCmdlet.ShouldProcess($gpo.DisplayName, 'Delete GPO')) { continue }
        Remove-GPO -Server $server -Guid $gpo.Id
        [pscustomobject]@{ DisplayName = $gpo.DisplayName; Id = $gpo.Id; Action = 'Deleted' }
    }
}

$plans = [ordered]@{}
if ($wef) {
    # Each policy marks its hosts under HyperI, for the script that puts a host back.
    $template = Format-SecurityTemplate -Sections '[Registry Values]', 'MACHINE\System\CurrentControlSet\Control\Lsa\SCENoApplyLegacyAuditPolicy=4,1', 'MACHINE\Software\HyperI\AuditPolicy\Applied=4,1'
    $audits = @(if ($asked -contains 'compliance') { 'compliance' }) + @(if ($FileAudit) { 'files' })
    $auditScripts = @('Set-HyperiRunKeyAudit.ps1') + @(if ($FileAudit) { 'Set-HyperiFileAudit.ps1' })
    $auditLines = for ($i = 0; $i -lt $auditScripts.Count; $i++) { "${i}CmdLine=$($auditScripts[$i])"; "${i}Parameters=$(if ($auditScripts[$i] -like '*FileAudit*') { '-ByPolicy' })" }
    $plans[$auditName] = @{
        Comment = 'Advanced audit policy for Windows Event Forwarding.'
        Plan    = @(
            [ordered]@{ Kind = 'File'; Path = 'Microsoft\Windows NT\Audit\audit.csv'; Encoding = 'ASCII'; Extension = $AuditExtension; Content = Get-AuditPolicy -More $audits }
            # Audit: Force audit policy subcategory settings to override audit policy category settings.
            [ordered]@{ Kind = 'File'; Path = 'Microsoft\Windows NT\SecEdit\GptTmpl.inf'; Encoding = 'Unicode'; Extension = $SecurityExtension; Content = $template }
            if ($FileAudit) { [ordered]@{ Kind = 'Policy'; Key = $FileAuditKey; Name = 'Enabled'; Type = 'DWord'; Value = 1 } }
            # Audit entries go on by startup scripts, because a GPO Registry or File System setting would replace the permissions too.
            foreach ($leaf in $auditScripts) { [ordered]@{ Kind = 'File'; Path = "Scripts\Startup\$leaf"; Encoding = 'UTF8'; Extension = $ScriptsExtension; Content = Get-Content -LiteralPath (Join-Path $PSScriptRoot $leaf) -Raw } }
            [ordered]@{ Kind = 'File'; Path = 'Scripts\psscripts.ini'; Encoding = 'Unicode'; Extension = $ScriptsExtension; Content = "`r`n[Startup]`r`n$($auditLines -join "`r`n")`r`n" }
        )
    }

    # A preferences service item sets WinRM to automatic through the service manager and starts it at refresh.
    # A registry Start value waits for a restart, and a host that ships WinRM disabled can't start it before then.
    $services = @'
<?xml version="1.0" encoding="utf-8"?>
<NTServices clsid="{2CFB484A-4E96-4b5d-A0B6-093D2F91E6AE}"><NTService clsid="{AB6F0B67-341F-4e51-92F9-005FBFBA1A43}" name="WinRM" image="4" changed="{changed}" uid="{uid}"><Properties startupType="AUTOMATIC" serviceName="WinRM" serviceAction="START" timeout="30"/></NTService>
</NTServices>
'@
    # A preferences local-group item adds NETWORK SERVICE to Event Log Readers by SID and keeps the other members.
    # It names the domain's own description of that group, as Windows blanks the host's where there is none.
    # Restricted Groups can't: the security extension fails to map NETWORK SERVICE back to a SID (error 1332).
    $groups = @'
<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}"><Group clsid="{6D4A79E4-529C-4481-ABD0-F5BD7EA93BA7}" name="Event Log Readers (built-in)" image="2" changed="{changed}" uid="{uid}"><Properties action="U" newName="" description="{about}" deleteAllUsers="0" deleteAllGroups="0" removeAccounts="0" groupSid="S-1-5-32-573" groupName="Event Log Readers (built-in)"><Members><Member name="NT AUTHORITY\NETWORK SERVICE" action="ADD" sid="S-1-5-20"/></Members></Properties></Group>
</Groups>
'@
    $about = [Security.SecurityElement]::Escape([string](Get-ADGroup -Server $server -Identity 'S-1-5-32-573' -Properties Description).Description)
    # Not the policy's own MaxSize, which would shrink a larger log.
    $sizes = @(if ($SecurityLogSizeMB) { "-SecurityLogSizeMB $SecurityLogSizeMB" }) + @(if ($scripts) { "-PowerShellLogSizeMB $PowerShellLogSizeMB" })
    $plans[$clientName] = @{
        Comment = 'Windows Event Forwarding client.'
        Plan    = @(
            for ($i = 0; $i -lt $SubscriptionManager.Count; $i++) { [ordered]@{ Kind = 'Policy'; Key = $ForwardingKey; Name = "$($i + 1)"; Type = 'String'; Value = $SubscriptionManager[$i] } }
            [ordered]@{ Kind = 'File'; Path = 'Microsoft\Windows NT\SecEdit\GptTmpl.inf'; Encoding = 'Unicode'; Extension = $SecurityExtension; Content = Format-SecurityTemplate -Sections '[Registry Values]', 'MACHINE\Software\HyperI\WefPolicy\Applied=4,1' }
            [ordered]@{ Kind = 'File'; Path = 'Preferences\Services\Services.xml'; Encoding = 'UTF8'; Extension = $ServicesExtension; Content = $services }
            if ($ScriptBlocks -or $scripts) { [ordered]@{ Kind = 'Policy'; Key = $ScriptBlockKey; Name = 'EnableScriptBlockLogging'; Type = 'DWord'; Value = [int]$scripts } }
            if ($CommandLines) { [ordered]@{ Kind = 'Policy'; Key = $CommandLineKey; Name = 'ProcessCreationIncludeCmdLine_Enabled'; Type = 'DWord'; Value = [int]($CommandLines -eq 'true') } }
            # A script, as it notes what each log was, and Group Policy's own preferences leave their values behind.
            [ordered]@{ Kind = 'File'; Path = 'Scripts\Startup\Set-HyperiWefHost.ps1'; Encoding = 'UTF8'; Extension = $ScriptsExtension; Content = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Set-HyperiWefHost.ps1') -Raw }
            [ordered]@{ Kind = 'File'; Path = 'Scripts\psscripts.ini'; Encoding = 'Unicode'; Extension = $ScriptsExtension; Content = "`r`n[Startup]`r`n0CmdLine=Set-HyperiWefHost.ps1`r`n0Parameters=$($sizes -join ' ')`r`n" }
            [ordered]@{ Kind = 'File'; Path = 'Preferences\Groups\Groups.xml'; Encoding = 'UTF8'; Extension = $LocalGroupsExtension; Content = $groups.Replace('{about}', $about) }
        )
    }
}
if ($TlsCheck) {
    # {folder} is this GPO's own, by the domain's name, so each host reads the profile from the DC it runs the script from.
    $given = if ($TlsCheckProfilePath) { '-TlsCheckProfilePath "{folder}\Machine\Scripts\Startup\profile.json"' } else { "-TlsCheckProfile $TlsCheckProfile" }
    $plans[$tlsName] = @{
        Comment = 'Hourly TLS check, reported to the HyperI-Compliance log.'
        Plan    = @(
            foreach ($leaf in $tlsFiles.Keys) { [ordered]@{ Kind = 'Copy'; Path = "Scripts\Startup\$leaf"; Source = $tlsFiles[$leaf]; Hash = Get-Sha256 -Bytes ([IO.File]::ReadAllBytes($tlsFiles[$leaf])) } }
            [ordered]@{ Kind = 'File'; Path = 'Scripts\psscripts.ini'; Encoding = 'Unicode'; Extension = $ScriptsExtension; Content = "`r`n[Startup]`r`n0CmdLine=Install-HyperiTlsCheck.ps1`r`n0Parameters=$given`r`n" }
        )
    }
}

if ($RemoveFromHosts) {
    $undone = [ordered]@{ 'tls\Install-HyperiTlsCheck.ps1' = "-Uninstall$(if ($Purge) { ' -Purge' })" }
    if (-not $asked) { $undone += [ordered]@{ 'wef\Set-HyperiFileAudit.ps1' = '-Uninstall'; 'wef\Set-HyperiRunKeyAudit.ps1' = '-Uninstall'; 'wef\Set-HyperiWefHost.ps1' = '-Uninstall' } }
    $plans[$removalName] = @{
        Comment = 'Puts hosts back as they were before the other HyperI group policies.'
        Plan    = @(
            foreach ($leaf in $undone.Keys) { [ordered]@{ Kind = 'File'; Path = "Scripts\Startup\$(Split-Path $leaf -Leaf)"; Encoding = 'UTF8'; Extension = $ScriptsExtension; Content = Get-Content -LiteralPath (Join-Path $repo $leaf) -Raw } }
            $i = 0
            $lines = foreach ($leaf in $undone.Keys) { "${i}CmdLine=$(Split-Path $leaf -Leaf)"; "${i}Parameters=$($undone[$leaf])"; $i++ }
            [ordered]@{ Kind = 'File'; Path = 'Scripts\psscripts.ini'; Encoding = 'Unicode'; Extension = $ScriptsExtension; Content = "`r`n[Startup]`r`n$($lines -join "`r`n")`r`n" }
        )
    }
}

$existing = @{}
$held = @(foreach ($name in $plans.Keys) {
        $gpo = Get-GPO -Server $server -Name $name -ErrorAction SilentlyContinue
        if (-not $gpo) { continue }
        $existing[$name] = $gpo
        $plans[$name].Current = "$($gpo.Description)" -like "*$MadeBy Contents $(Get-PlanMark -Plan $plans[$name].Plan), version $(Get-GpoVersion -Gpo $gpo)."
        if ($plans[$name].Current -or $UpdateLinked) { continue }
        $links = @(Get-GpoLink -Gpo $gpo)
        if ($links) { "'$name' holds other settings and is linked to $($links -join ' and '). With -UpdateLinked its hosts take the change at their next refresh." }
        elseif (Test-GpoEdited -Gpo $gpo) { "'$name' wasn't made by this script, or was edited since. -UpdateLinked replaces those settings, or give another -Prefix." }
    })
if ($wef -and -not $TlsCheck -and (Get-GPO -Server $server -Name $tlsName -ErrorAction SilentlyContinue)) { Write-Warning "'$tlsName' stays as it is, as -Profiles doesn't name tls-check. To take the check off hosts, unlink that one and see -RemoveFromHosts." }
if ($held) { throw "Nothing was changed:`n$($held -join "`n")" }

$done = foreach ($name in $plans.Keys) {
    $gpo = $existing[$name]
    if ($gpo -and $plans[$name].Current) { $action = 'Unchanged' }
    elseif (-not $PSCmdlet.ShouldProcess($name, $(if ($gpo) { 'Update GPO' } else { 'Create GPO' }))) { continue }
    else {
        $action = if ($gpo) { 'Updated' } else { 'Created' }
        if (-not $gpo) { $gpo = New-GPO -Server $server -Name $name -Comment "$($plans[$name].Comment) $MadeBy" }
        Set-GpoPlan -Gpo $gpo -Plan $plans[$name].Plan -Comment $plans[$name].Comment -Existing ($action -eq 'Updated')
    }
    [pscustomobject]@{ DisplayName = $gpo.DisplayName; Id = $gpo.Id; GpoStatus = $gpo.GpoStatus; Action = $action }
}

$everyone = New-Object Security.Principal.SecurityIdentifier('S-1-1-0')
$does = if ($undo) { 'Stop auditing' } else { 'Audit' }
if (($AuditReplication -or $AuditDirectoryChanges) -and -not $undo) {
    Write-Warning "Auditing on $($domain.DistinguishedName) itself changes at once, on every domain controller, whatever the GPOs are linked to. To undo it, run this script with -RemoveDomainAudit and the same -Audit switches."
}

if ($AuditReplication) {
    Edit-DomainAudit -What "$does directory replication rights" -Path "AD:\$($domain.DistinguishedName)" -Rules @(foreach ($right in $ReplicationRights) {
            New-Object DirectoryServices.ActiveDirectoryAuditRule($everyone, [DirectoryServices.ActiveDirectoryRights]::ExtendedRight, [Security.AccessControl.AuditFlags]::Success, [guid]$right)
        })
}

if ($AuditDirectoryChanges) {
    # Every right bar the read ones, as Defender for Identity's Full control minus List contents, Read permissions and Read all properties.
    $rights = [DirectoryServices.ActiveDirectoryRights]'CreateChild, DeleteChild, Self, WriteProperty, DeleteTree, ExtendedRight, Delete, WriteDacl, WriteOwner'
    $rootDse = Get-ADRootDSE -Server $server
    $guids = [ordered]@{}
    foreach ($class in $AuditedClasses) {
        $found = Get-ADObject -Server $server -SearchBase $rootDse.schemaNamingContext -Filter "lDAPDisplayName -eq '$class'" -Properties schemaIDGUID
        if ($found) { $guids[$class] = [guid]$found.schemaIDGUID }
    }
    $rulesFor = {
        param([string[]]$Classes)
        foreach ($class in $Classes) {
            if (-not $guids.Contains($class)) { continue }
            New-Object DirectoryServices.ActiveDirectoryAuditRule($everyone, $rights, [Security.AccessControl.AuditFlags]::Success, [DirectoryServices.ActiveDirectorySecurityInheritance]::Descendents, $guids[$class])
            # Creation (5137) is logged from the parent container's entry, so every container audits creating and deleting the class.
            New-Object DirectoryServices.ActiveDirectoryAuditRule($everyone, [DirectoryServices.ActiveDirectoryRights]'CreateChild, DeleteChild', [Security.AccessControl.AuditFlags]::Success, $guids[$class], [DirectoryServices.ActiveDirectorySecurityInheritance]::All)
        }
    }
    Edit-DomainAudit -What "$does directory changes" -Path "AD:\$($domain.DistinguishedName)" -Rules @(& $rulesFor $AuditedClasses)
    # AD-integrated zones live in the DNS application partitions, which the domain root's entries don't reach.
    foreach ($partition in @($rootDse.namingContexts | Where-Object { $_ -match '^DC=(DomainDnsZones|ForestDnsZones),' })) {
        $zones = "CN=MicrosoftDNS,$partition"
        if (Get-ADObject -Server $server -Filter "distinguishedName -eq '$zones'" -SearchBase $partition -ErrorAction SilentlyContinue) { Edit-DomainAudit -What "$does DNS record changes" -Path "AD:\$zones" -Rules @(& $rulesFor 'dnsNode') }
    }
}

if ($DomainControllerReaders) {
    # By SID, so it works in every language. Adding S-1-5-20 creates its foreign security principal.
    $readers = [ADSI]"LDAP://$server/<SID=S-1-5-32-573>"
    $there = [bool]@($readers.Properties['member'] | Where-Object { $_ -like 'CN=S-1-5-20,*' }).Count
    $same = $there -ne $undo
    if ($same -or $PSCmdlet.ShouldProcess("Event Log Readers in $($domain.DNSRoot)", $(if ($undo) { 'Take NETWORK SERVICE out' } else { 'Add NETWORK SERVICE' }))) {
        if (-not $same -and $undo) { $readers.Remove("LDAP://$server/<SID=S-1-5-20>") }
        elseif (-not $same) { $readers.Add("LDAP://$server/<SID=S-1-5-20>") }
        [pscustomobject]@{ DisplayName = "NETWORK SERVICE $(if ($undo) { 'out of' } else { 'in' }) Event Log Readers of $($domain.DNSRoot)"; Id = $null; GpoStatus = $null; Action = $(if ($same) { 'Unchanged' } else { 'Updated' }) }
    }
}

$done
