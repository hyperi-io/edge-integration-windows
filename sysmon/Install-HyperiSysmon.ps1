<#
.SYNOPSIS
Install Sysmon with a config, or bring an installed Sysmon up to date.

.DESCRIPTION
Installs Sysmon where it is absent, replaces it where the supplied binary is
newer, and reloads the config where only the config differs. A host already on
the same version and config is left alone, so the script is safe to run on a
schedule.

Sysmon is Microsoft's and is not shipped with this script. It is downloaded
from Microsoft, or taken from a copy you name with -SysmonSource. Using Sysmon
accepts the Sysinternals licence terms, so the script stops unless you pass
-AcceptEula: https://learn.microsoft.com/sysinternals/license-terms

.PARAMETER ConfigPath
The Sysmon config XML to load.

.PARAMETER SysmonSource
The HTTPS URL of Sysmon.zip, or a path to Sysmon.zip, to the Sysmon executable,
or to a folder that holds it. The default is Microsoft's download URL.

.PARAMETER DnsTier
DNS query logging to use in place of the level's own: targeted (lookups by
suspicious processes and of tunnelling and paste services), full (every lookup
except those by Defender for Endpoint, and those of OCSP and CRL
hosts, the local machine and Windows' connectivity check) or standard (as full,
without reverse lookups and those by Chrome, Firefox, SentinelOne and Windows Search at their
install paths). The filters come from dns\hyperi-dns-<tier>.xml beside this script.

.PARAMETER Overlay
Logging to add for what the host does, from overlays\hyperi-overlay-<name>.xml
beside this script: dc for a domain controller, webserver for IIS, Apache, nginx,
PHP or Tomcat, sql for SQL Server. An overlay only adds logging.

.PARAMETER AttackLabels
on puts the MITRE ATT&CK technique of the rule that matched in each event's
RuleName, off the name of the rule's file. A rule that fits no technique has
neither. Left out, a host keeps what it has, and one with no labels gets none. The configs without labels are in unlabelled\
beside this script. A config of your own has none there, so it loads as it is,
with a warning if its rules have technique ids.

.PARAMETER UseBuiltIn
Turn on Windows' built-in Sysmon (Windows 11 and Windows Server 2022 and 2025) and use
it, uninstalling a Sysinternals Sysmon first: the two can't run together.
Without it, the built-in Sysmon is used only where its optional feature is
already on. Its log appears after the next restart.

.PARAMETER Uninstall
Uninstall Sysmon and remove what this script recorded under
HKLM\SOFTWARE\HyperI\Sysmon.

.PARAMETER AcceptEula
Accept the Sysinternals licence terms on behalf of the organisation that runs
this host.

.OUTPUTS
An object with Action (Installed, Upgraded, ConfigUpdated, Unchanged,
Uninstalled or NotInstalled), the Sysmon Version, BuiltIn, the ConfigHash
now loaded, AttackLabels, on or off, and RestartNeeded, true while the Sysmon
log is not there yet.
Where Windows' built-in Sysmon is running, the script loads the config into it
and neither downloads nor replaces Sysmon.
After a run that leaves the config loaded, HKLM\SOFTWARE\HyperI\Sysmon holds
ConfigFileHash (the SHA256 of -ConfigPath), DnsTier, Overlay and AttackLabels,
for deployment tools to detect the install by.

.EXAMPLE
.\Install-HyperiSysmon.ps1 -ConfigPath .\hyperi-sysmon-medium.xml -AcceptEula

.EXAMPLE
.\Install-HyperiSysmon.ps1 -ConfigPath .\hyperi-sysmon-medium.xml -SysmonSource \\files\tools\Sysmon -AcceptEula
#>
#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Install')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Install')]
    [string]$ConfigPath,

    [Parameter(ParameterSetName = 'Install')]
    [string]$SysmonSource = 'https://download.sysinternals.com/files/Sysmon.zip',

    [Parameter(ParameterSetName = 'Install')]
    [ValidateSet('targeted', 'standard', 'full')]
    [string]$DnsTier,

    [Parameter(ParameterSetName = 'Install')]
    [ValidateSet('dc', 'webserver', 'sql')]
    [string[]]$Overlay,

    [Parameter(ParameterSetName = 'Install')]
    [ValidateSet('on', 'off')]
    [string]$AttackLabels,

    [Parameter(ParameterSetName = 'Install')]
    [switch]$UseBuiltIn,

    [Parameter(Mandatory, ParameterSetName = 'Uninstall')]
    [switch]$Uninstall,

    [Parameter(ParameterSetName = 'Install')]
    [switch]$AcceptEula
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$LicenceUrl = 'https://learn.microsoft.com/sysinternals/license-terms'
$DriverParameters = 'HKLM:\SYSTEM\CurrentControlSet\Services\SysmonDrv\Parameters'
$StateKey = 'SOFTWARE\HyperI\Sysmon'
$RestartFirst = "Windows can't delete Sysmon's service: it crashed while it stopped, or a program holds it open. This host has no Sysmon now. Restart it, then run this again."
# Microsoft Root Certificate Authority 2010 and 2011, which Sysinternals binaries chain to.
$MicrosoftRoots = @('3B1EFD3A66EA28B16697394703A72CA340A05BD5', '8F43288AD272F3103B6FB1428485EA3014C0BCFE')

function Get-SysmonExecutableName {
    # A 32-bit PowerShell sees x86 in PROCESSOR_ARCHITECTURE and the machine's own in PROCESSOR_ARCHITEW6432.
    $machine = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    if ($machine -eq 'ARM64') { return 'Sysmon64a.exe' }
    if ([Environment]::Is64BitOperatingSystem) { return 'Sysmon64.exe' }
    return 'Sysmon.exe'
}

function New-StagingDirectory {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Staging runs under -WhatIf too, which previews only the install.')]
    param()
    # Only SYSTEM and Administrators can write here, so nothing unelevated can swap a file in.
    $security = New-Object Security.AccessControl.DirectorySecurity
    $security.SetAccessRuleProtection($true, $false)
    foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
        $rule = New-Object Security.AccessControl.FileSystemAccessRule(
            (New-Object Security.Principal.SecurityIdentifier($sid)), 'FullControl',
            'ContainerInherit, ObjectInherit', 'None', 'Allow')
        $security.AddAccessRule($rule)
    }
    $path = Join-Path (Join-Path $env:SystemRoot 'Temp') ('hyperi-sysmon-' + [IO.Path]::GetRandomFileName())
    # Created with its permissions in one step. PowerShell 7 has the same call as an extension method.
    if ($PSVersionTable.PSEdition -eq 'Desktop') { [void][IO.Directory]::CreateDirectory($path, $security) }
    else { [void][IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]$path, $security) }
    return $path
}

function Copy-SysmonSource {
    # Copies the Sysmon executable from a URL, a zip, a folder or the file itself into the staging folder.
    param([string]$Source, [string]$Name, [string]$Staging)

    if ($Source -match '^http://') { throw "$Source is not HTTPS." }
    if ($Source -match '^https://') {
        $archive = Join-Path $Staging 'Sysmon.zip'
        $protocols = [int][Net.ServicePointManager]::SecurityProtocol
        # TLS 1.2, and 1.3 (12288) where it was on. 0 leaves the choice to Windows.
        if ($protocols) { [Net.ServicePointManager]::SecurityProtocol = ($protocols -band 12288) -bor [int][Net.SecurityProtocolType]::Tls12 }
        try { Invoke-WebRequest -Uri $Source -OutFile $archive -UseBasicParsing }
        finally { [Net.ServicePointManager]::SecurityProtocol = $protocols }
        $Source = $archive
    }
    if (-not (Test-Path -LiteralPath $Source)) {
        throw "Sysmon source not found: $Source"
    }
    $target = Join-Path $Staging $Name
    if ((Get-Item -LiteralPath $Source).PSIsContainer) {
        Copy-Item -LiteralPath (Join-Path $Source $Name) -Destination $target -WhatIf:$false
    }
    elseif ([IO.Path]::GetExtension($Source) -eq '.zip') {
        # Only the program's entry, as an entry named ..\..\file could land outside the folder.
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [IO.Compression.ZipFile]::OpenRead((Get-Item -LiteralPath $Source).FullName)
        try {
            # Microsoft's zip has the names in lower case, and GetEntry matches case.
            $entry = $zip.Entries | Where-Object { $_.FullName -eq $Name } | Select-Object -First 1
            if (-not $entry) { throw "$Source holds no $Name." }
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $target)
        }
        finally { $zip.Dispose() }
    }
    else {
        Copy-Item -LiteralPath $Source -Destination $target -WhatIf:$false
    }
    return $target
}

function Set-DnsTier {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Edits only the staged copy of the config.')]
    # Replaces the config's DNS filters with the tier's, one RuleGroup per filter as the build writes them.
    param([string]$ConfigFile, [string]$Tier, [string]$Folder)

    $fragmentPath = Join-Path $Folder "dns\hyperi-dns-$Tier.xml"
    if (-not (Test-Path -LiteralPath $fragmentPath)) {
        throw "DNS tier file not found: $fragmentPath"
    }
    $document = New-Object Xml.XmlDocument
    $document.PreserveWhitespace = $true
    $document.Load($ConfigFile)
    $fragment = New-Object Xml.XmlDocument
    $fragment.Load($fragmentPath)
    $filtering = $document.SelectSingleNode('/Sysmon/EventFiltering')
    foreach ($group in @($filtering.SelectNodes('RuleGroup[DnsQuery]'))) {
        [void]$filtering.RemoveChild($group)
    }
    foreach ($group in @($fragment.SelectNodes('/Sysmon/EventFiltering/RuleGroup[DnsQuery]'))) {
        [void]$filtering.AppendChild($document.ImportNode($group, $true))
    }
    $document.Save($ConfigFile)
}

function Add-Overlay {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Edits only the staged copy of the config.')]
    # An overlay include joins the level's include filter for that event, only where one exists, so it never
    # narrows an event the level logs in full. An overlay's empty exclude logs the event in full.
    param([string]$ConfigFile, [string]$Name, [string]$Folder)

    $overlayPath = Join-Path $Folder "overlays\hyperi-overlay-$Name.xml"
    if (-not (Test-Path -LiteralPath $overlayPath)) {
        throw "Overlay file not found: $overlayPath"
    }
    $document = New-Object Xml.XmlDocument
    $document.PreserveWhitespace = $true
    $document.Load($ConfigFile)
    $overlay = New-Object Xml.XmlDocument
    $overlay.Load($overlayPath)
    $filtering = $document.SelectSingleNode('/Sysmon/EventFiltering')
    foreach ($group in @($overlay.SelectNodes('/Sysmon/EventFiltering/RuleGroup'))) {
        foreach ($filter in @($group.ChildNodes | Where-Object { $_.NodeType -eq 'Element' })) {
            $eventName = $filter.LocalName
            $levelInclude = $filtering.SelectSingleNode("RuleGroup/$eventName[@onmatch='include']")
            if ($filter.GetAttribute('onmatch') -eq 'exclude') {
                if ($filter.SelectNodes('*').Count -gt 0) { throw "$overlayPath excludes $eventName events." }
                if ($levelInclude) { [void]$filtering.RemoveChild($levelInclude.ParentNode) }
                if (-not $filtering.SelectSingleNode("RuleGroup/$eventName[@onmatch='exclude']")) {
                    [void]$filtering.AppendChild($document.ImportNode($group, $true))
                }
            }
            elseif ($levelInclude) {
                # Ahead of the level's rules, as Sysmon names an event after the first that matches.
                $first = $levelInclude.FirstChild
                foreach ($rule in @($filter.SelectNodes('*'))) {
                    [void]$levelInclude.InsertBefore($document.ImportNode($rule, $true), $first)
                }
            }
        }
    }
    $document.Save($ConfigFile)
}

function Get-NamelessConfig {
    # A config with its rule and group names taken out, so two that log the same events are equal.
    param([string]$Path)

    $document = New-Object Xml.XmlDocument
    $document.Load($Path)
    foreach ($named in @($document.SelectNodes('//*[@name]'))) { $named.RemoveAttribute('name') }
    return $document.OuterXml
}

function Remove-AttackLabel {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Edits only the staged copy of the config.')]
    # Swaps the staged config for the copy without labels that logs the same events. The copies come from this
    # script's folder, because a user may be able to write beside -ConfigPath.
    param([string]$ConfigFile)

    $folder = Join-Path $PSScriptRoot 'unlabelled'
    if (-not (Test-Path -LiteralPath $folder)) { throw "Configs without ATT&CK labels not found: $folder" }
    $wanted = Get-NamelessConfig -Path $ConfigFile
    foreach ($copy in @(Get-ChildItem -LiteralPath $folder -Filter 'hyperi-sysmon-*.xml' -File)) {
        if ((Get-NamelessConfig -Path $copy.FullName) -ceq $wanted) {
            # Copy-Item would bring a read-only attribute with it.
            [IO.File]::WriteAllBytes($ConfigFile, [IO.File]::ReadAllBytes($copy.FullName))
            return
        }
    }
    $document = New-Object Xml.XmlDocument
    $document.Load($ConfigFile)
    if ($document.SelectSingleNode("//*[contains(@name, 'technique_id=')]")) {
        Write-Warning "$ConfigPath has ATT&CK technique ids and no copy without them in $folder, so its rules keep them."
    }
}

function Lock-File {
    # Other processes may read the file but not change, replace or delete it while the handle is open.
    param([string]$Path)
    return [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
}

function Assert-MicrosoftSigned {
    param([string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) {
        throw "Sysmon executable not found: $Path"
    }
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
        throw "$Path is not validly signed by Microsoft (status $($signature.Status))."
    }
    # Any Microsoft-signed program could be renamed Sysmon64.exe. Both Sysmons, Windows' and Sysinternals', carry this name.
    $product = (Get-Item -LiteralPath $Path).VersionInfo.ProductName
    if ($product -ne 'Sysinternals Sysmon') { throw "$Path is $product, not Sysinternals Sysmon." }
    $chain = New-Object Security.Cryptography.X509Certificates.X509Chain
    [void]$chain.Build($signature.SignerCertificate)
    $root = $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate.Thumbprint
    if ($MicrosoftRoots -notcontains $root) {
        throw "$Path is signed under root $root, which is not a Microsoft code signing root."
    }
}

function Get-FileVersion {
    # The numeric parts, because Windows' own binaries append a build label to the FileVersion string.
    param([string]$Path)
    $info = (Get-Item -LiteralPath $Path).VersionInfo
    return New-Object Version($info.FileMajorPart, $info.FileMinorPart, $info.FileBuildPart, $info.FilePrivatePart)
}

function Get-InstalledSysmon {
    # Returns the installed Sysmon's service name, executable and version, or $null.
    foreach ($name in 'Sysmon64', 'Sysmon64a', 'Sysmon') {
        $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$name'"
        if ($service) {
            # Remove-ServiceKey took its key, and Windows still lists it.
            if (-not (Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name")) { throw $RestartFirst }
            $path = $service.PathName.Trim('"')
            return [pscustomobject]@{
                Name    = $name
                Path    = $path
                Version = Get-FileVersion -Path $path
                # Windows' own Sysmon runs from System32. The Sysinternals one runs from the Windows folder.
                BuiltIn = (Split-Path -Parent $path) -eq [Environment]::SystemDirectory
            }
        }
    }
    return $null
}

function Get-BuiltInSysmonPath {
    # The optional feature adds sysmon.exe to System32. A 32-bit PowerShell reaches it through Sysnative.
    $folder = if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { 'Sysnative' } else { 'System32' }
    $path = Join-Path $env:windir "$folder\sysmon.exe"
    if (Test-Path -LiteralPath $path) { return $path }
    return $null
}

function Get-LoadedConfigHash {
    # Sysmon records the hash of the config it loaded as SHA256=<hex>.
    $value = Get-ItemProperty -LiteralPath $DriverParameters -Name ConfigHash -ErrorAction SilentlyContinue
    if ($value) { return ($value.ConfigHash -replace '^SHA256=', '').ToUpperInvariant() }
    return ''
}

function Get-RulesHash {
    # A direct edit of the Rules value logs no Sysmon event and leaves ConfigHash as it was.
    $value = Get-ItemProperty -LiteralPath $DriverParameters -Name Rules -ErrorAction SilentlyContinue
    if (-not $value) { return '' }
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash([byte[]]$value.Rules)) -replace '-', '') }
    finally { $sha.Dispose() }
}

function Test-LoadedAttackLabel {
    # Sysmon keeps its rules' names in Rules as UTF-16. One character a byte finds them at any offset.
    $value = Get-ItemProperty -LiteralPath $DriverParameters -Name Rules -ErrorAction SilentlyContinue
    if (-not $value) { return $false }
    $bytes = [Text.Encoding]::GetEncoding(28591)
    return $bytes.GetString([byte[]]$value.Rules).Contains($bytes.GetString([Text.Encoding]::Unicode.GetBytes('technique_id=')))
}

function Get-LocalMachine {
    # The 64-bit view, so a 32-bit PowerShell, as some deployment agents start, does not write under WOW6432Node.
    return [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
}

function Get-Recorded {
    param([string]$Name)

    $machine = Get-LocalMachine
    try {
        $key = $machine.OpenSubKey($StateKey)
        if (-not $key) { return '' }
        try { return [string]$key.GetValue($Name, '') } finally { $key.Dispose() }
    }
    finally { $machine.Dispose() }
}

function Save-Label {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'The caller checks ShouldProcess.')]
    param([string]$Labels)

    $machine = Get-LocalMachine
    try {
        $key = $machine.CreateSubKey($StateKey)
        try {
            # -ConfigPath is the same file with labels or without, so its hash would say this change had loaded.
            if ($key.GetValue('AttackLabels') -ne $Labels) { $key.DeleteValue('ConfigFileHash', $false) }
            $key.SetValue('AttackLabels', $Labels)
        }
        finally { $key.Dispose() }
    }
    finally { $machine.Dispose() }
}

function Save-State {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'The caller checks ShouldProcess.')]
    param([string]$ConfigFileHash)

    $machine = Get-LocalMachine
    try {
        $key = $machine.CreateSubKey($StateKey)
        try {
            $key.SetValue('RulesHash', (Get-RulesHash))
            $key.SetValue('ConfigFileHash', $ConfigFileHash)
            $key.SetValue('DnsTier', [string]$DnsTier)
            $key.SetValue('Overlay', ((@($Overlay) | Where-Object { $_ } | Sort-Object -Unique) -join ','))
        }
        finally { $key.Dispose() }
    }
    finally { $machine.Dispose() }
}

function Remove-State {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'The caller checks ShouldProcess.')]
    param([switch]$KeepLabels)

    $labels = if ($KeepLabels) { Get-Recorded -Name AttackLabels }
    $machine = Get-LocalMachine
    try { $machine.DeleteSubKeyTree($StateKey, $false) } finally { $machine.Dispose() }
    if ($labels) { Save-Label -Labels $labels }
}

function Remove-ServiceKey {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'The caller checks ShouldProcess.')]
    # Windows forgets a service at its next start where its key is gone.
    param([Parameter(Mandatory)][string]$Name)
    $ErrorActionPreference = 'Stop'
    $machine = Get-LocalMachine
    try { $machine.DeleteSubKeyTree("SYSTEM\CurrentControlSet\Services\$Name", $false) } finally { $machine.Dispose() }
}

function Invoke-Sysmon {
    param([string]$Path, [string[]]$Arguments)

    # Sysmon prints its banner on stderr, which 'Stop' would turn into a failure.
    $ErrorActionPreference = 'Continue'
    # Error 32 is a sharing violation: an install straight after an uninstall finds the old binary still locked. Sysmon 15.31 exits 1 and prints it.
    for ($attempt = 1; $attempt -le 10; $attempt++) {
        $output = & $Path @Arguments 2>&1 | ForEach-Object { "$_" }
        $code = $LASTEXITCODE
        $held = $code -eq 32 -or ($code -ne 0 -and ($output -join ' ') -match 'os error 32\b')
        if ($held) { Start-Sleep -Seconds 2; continue }
        # An uninstall can stop the service but fail to delete it, leaving it stopped. A later -u can finish the job, except after a crash.
        if ($code -ne 0 -and $Arguments -contains '-u' -and $attempt -le 3 -and ($output -join ' ') -match 'DeleteService failed') { Start-Sleep -Seconds 5; continue }
        # A first install on Windows 11 build 26300 and Server 2025 can fail registering the event manifest, and the next try succeeds.
        if ($code -ne 0 -and $Arguments -contains '-i' -and $attempt -le 3 -and ($output -join ' ') -match 'Event manifest installation failed') { Start-Sleep -Seconds 2; continue }
        break
    }
    $name = [IO.Path]::GetFileNameWithoutExtension($Path)
    $stopped = -not (Get-Process -Name $name -ErrorAction SilentlyContinue)
    if ($code -ne 0 -and $stopped -and $Arguments -contains '-u' -and ($output -join ' ') -match 'DeleteService failed') {
        # Sysmon 15.31's service can crash while it stops. It keeps its protection, so nothing can delete it. -u has removed its driver.
        Remove-ServiceKey -Name $name
        throw "$RestartFirst`n$($output -join "`n")"
    }
    $global:LASTEXITCODE = $code
    if ($held) {
        throw "$Path could not replace the Sysmon binary in $env:SystemRoot because a process holds it. A PowerShell session that has read Sysmon events keeps it open: close it and run again.`n$($output -join "`n")"
    }
    if ($code -ne 0) {
        # Name both services' state, so a failed uninstall says what still held them.
        $state = (& sc.exe query $name 2>&1) + (& sc.exe query SysmonDrv 2>&1) | ForEach-Object { "$_" }
        throw "$Path $($Arguments -join ' ') exited $code`n$($output -join "`n")`n$($state -join "`n")"
    }
    if ($Arguments -contains '-u') {
        # The service process, and the SysmonDrv driver marked for deletion, can outlive -u by a few seconds.
        for ($wait = 0; $wait -lt 30; $wait++) {
            $null = & sc.exe query SysmonDrv 2>&1
            # sc.exe exits 1060 once a service no longer exists, drivers included.
            $driverGone = $LASTEXITCODE -eq 1060
            $left = (Get-Process -Name $name -ErrorAction SilentlyContinue) -or (Get-Service -Name $name -ErrorAction SilentlyContinue) -or -not $driverGone
            if (-not $left) { break }
            Start-Sleep -Seconds 1
        }
        # sc.exe's 1060 is the answer we waited for, not a failure for the caller to see.
        $global:LASTEXITCODE = 0
    }
}

function Switch-Sysmon {
    # Throws even where it puts the old one back.
    param([string]$Installed, [string]$Source, [string]$Config, [string]$Staging)

    Assert-MicrosoftSigned -Path $Installed
    # An uninstall deletes the program, so this keeps a copy.
    $folder = Join-Path $Staging 'previous'
    New-Item -ItemType Directory -Path $folder -Force | Out-Null
    $previous = Join-Path $folder (Split-Path -Leaf $Installed)
    Copy-Item -LiteralPath $Installed -Destination $previous
    $lock = Lock-File -Path $previous
    try {
        Assert-MicrosoftSigned -Path $previous
        # Moving a file to its own name does nothing, and fails where another program would stop it being replaced.
        try { [IO.File]::Move($Installed, $Installed) }
        catch { throw "Another program holds $Installed open, so Sysmon was left as it was. Close it and run again.`n$($_.Exception.Message)" }
        # With no record, deployment tools try again after a failure and no later run trusts the rules left in the registry.
        # The labels stay, as the next run asks for what the host had.
        Remove-State -KeepLabels
        # From the copy, as Sysmon 15.31 removes its own running file with a script that tries for 30 seconds, and could delete the new one.
        try { Invoke-Sysmon -Path $previous -Arguments '-accepteula', '-u' }
        # A failure that still removed the service goes on to the install, as the host has no Sysmon by then.
        catch { if (Get-Service -Name ([IO.Path]::GetFileNameWithoutExtension($Installed)) -ErrorAction SilentlyContinue) { throw } }
        # A PowerShell session that has read Sysmon's events keeps the file from being written, but not from being moved.
        Move-Item -LiteralPath $Installed -Destination (Join-Path $folder 'replaced.exe') -Force -ErrorAction SilentlyContinue
        try { Invoke-Sysmon -Path $Source -Arguments '-accepteula', '-i', $Config; return }
        catch { $problem = $_.Exception.Message }

        # Clears what the failed install left, and fails where it left nothing.
        try { Invoke-Sysmon -Path $Source -Arguments '-accepteula', '-u', 'force' } catch { $problem += "`n$($_.Exception.Message)" }
        $running = 'this config'
        try { Invoke-Sysmon -Path $previous -Arguments '-accepteula', '-i', $Config }
        catch {
            # An older Sysmon rejects a config written for a newer schema.
            $problem += "`n$($_.Exception.Message)"
            $running = "Sysmon's default config"
            try { Invoke-Sysmon -Path $previous -Arguments '-accepteula', '-i' }
            catch { throw "This host has no Sysmon. The new one didn't install, and the one before it didn't go back.`n$problem`n$($_.Exception.Message)" }
        }
        throw "The new Sysmon didn't install, so $(Get-FileVersion -Path $previous) is back, running $running.`n$problem"
    }
    finally { $lock.Dispose() }
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an elevated session: installing Sysmon needs administrator rights.'
}
if ($Uninstall) {
    $installed = Get-InstalledSysmon
    $action = 'NotInstalled'
    if ($installed -and $PSCmdlet.ShouldProcess("Sysmon $($installed.Version)", 'Uninstall')) {
        Assert-MicrosoftSigned -Path $installed.Path
        try { Invoke-Sysmon -Path $installed.Path -Arguments '-accepteula', '-u' }
        catch {
            if (-not (Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$($installed.Name)")) { Remove-State }
            throw
        }
        $action = 'Uninstalled'
    }
    if ($PSCmdlet.ShouldProcess("HKLM\$StateKey", 'Remove')) { Remove-State }
    return [pscustomobject]@{ Action = $action; Version = $null; ConfigHash = '' }
}
if (-not $AcceptEula) {
    throw "Sysmon is licensed by Microsoft under the Sysinternals licence terms: $LicenceUrl`nRead them, then pass -AcceptEula to accept them for your organisation."
}

$staging = New-StagingDirectory
$locks = @()
try {
    $config = Join-Path $staging 'sysmon-config.xml'
    # Staging runs under -WhatIf too, so a preview checks the same files the install would load.
    Copy-Item -LiteralPath (Resolve-Path -LiteralPath $ConfigPath).Path -Destination $config -WhatIf:$false
    # A read-only -ConfigPath makes a read-only copy, which nothing below could edit.
    [IO.File]::SetAttributes($config, [IO.FileAttributes]::Normal)
    $configFileHash = (Get-FileHash -LiteralPath $config -Algorithm SHA256).Hash.ToUpperInvariant()
    $labels = $AttackLabels
    # The record comes first, as someone may have edited the loaded rules.
    if (-not $labels) { $labels = Get-Recorded -Name AttackLabels }
    if (-not $labels) { $labels = if (Test-LoadedAttackLabel) { 'on' } else { 'off' } }
    # Recorded before anything changes, so a run that fails after an uninstall keeps the choice.
    if ($PSCmdlet.ShouldProcess("HKLM\$StateKey", "Record ATT&CK labels $labels")) { Save-Label -Labels $labels }
    $fragments = $PSScriptRoot
    if ($labels -eq 'off') {
        $fragments = Join-Path $PSScriptRoot 'unlabelled'
        Remove-AttackLabel -ConfigFile $config
    }
    if ($DnsTier) { Set-DnsTier -ConfigFile $config -Tier $DnsTier -Folder $fragments }
    foreach ($name in $Overlay) { Add-Overlay -ConfigFile $config -Name $name -Folder $fragments }
    $locks += Lock-File -Path $config
    $wanted = (Get-FileHash -LiteralPath $config -Algorithm SHA256).Hash.ToUpperInvariant()

    # A built-in Sysmon is Windows' to service, so it only ever gets our config loaded.
    $installed = Get-InstalledSysmon
    $standalone = $installed -and -not $installed.BuiltIn
    $action = 'Unchanged'
    $builtIn = Get-BuiltInSysmonPath
    if ($UseBuiltIn -and -not $builtIn) {
        # A preview stops here, as the built-in Sysmon isn't there to compare.
        if (-not $PSCmdlet.ShouldProcess('Sysmon optional feature', 'Enable, and change to the built-in Sysmon')) { return }
        try { $null = Enable-WindowsOptionalFeature -Online -FeatureName Sysmon -NoRestart -ErrorAction Stop }
        catch { throw "This Windows has no built-in Sysmon to turn on. It comes with updates from 2026 for Windows 11 and Windows Server 2022 and 2025.`n$_" }
        $builtIn = Get-BuiltInSysmonPath
        if (-not $builtIn) { throw "The Sysmon feature is on, but $env:windir\System32\sysmon.exe is not there yet. Restart, then run this again." }
    }
    $toBuiltIn = $builtIn -and $standalone -and $UseBuiltIn
    if ($toBuiltIn -or ($builtIn -and -not $installed)) {
        $source = $builtIn
        Assert-MicrosoftSigned -Path $source
        $sourceVersion = Get-FileVersion -Path $source
    }
    elseif ($standalone -or -not $installed) {
        $source = Copy-SysmonSource -Source $SysmonSource -Name (Get-SysmonExecutableName) -Staging $staging
        $locks += Lock-File -Path $source
        Assert-MicrosoftSigned -Path $source
        $sourceVersion = Get-FileVersion -Path $source
    }

    if (-not $installed) {
        if ($PSCmdlet.ShouldProcess("Sysmon $sourceVersion", 'Install')) {
            Invoke-Sysmon -Path $source -Arguments '-accepteula', '-i', $config
            $action = 'Installed'
        }
    }
    elseif ($toBuiltIn -or ($standalone -and $sourceVersion -gt $installed.Version)) {
        $change = if ($toBuiltIn) { 'Change to the built-in Sysmon' } else { 'Upgrade' }
        if ($PSCmdlet.ShouldProcess("Sysmon $($installed.Version) to $sourceVersion", $change)) {
            Switch-Sysmon -Installed $installed.Path -Source $source -Config $config -Staging $staging
            $action = if ($toBuiltIn) { 'Installed' } else { 'Upgraded' }
        }
    }
    elseif ((Get-LoadedConfigHash) -ne $wanted -or (Get-RulesHash) -ne (Get-Recorded -Name RulesHash)) {
        if ($PSCmdlet.ShouldProcess($ConfigPath, 'Load config')) {
            Assert-MicrosoftSigned -Path $installed.Path
            Invoke-Sysmon -Path $installed.Path -Arguments '-accepteula', '-c', $config
            $action = 'ConfigUpdated'
        }
    }

    $now = Get-InstalledSysmon
    if ($action -ne 'Unchanged') {
        Assert-MicrosoftSigned -Path $now.Path
        if ((Get-LoadedConfigHash) -ne $wanted) {
            throw "Sysmon reports config hash $(Get-LoadedConfigHash), and $ConfigPath is $wanted."
        }
    }
    if ($now -and (Get-LoadedConfigHash) -eq $wanted -and $PSCmdlet.ShouldProcess("HKLM\$StateKey", 'Record the loaded config')) {
        Save-State -ConfigFileHash $configFileHash
    }
    [pscustomobject]@{
        Action     = $action
        Version    = if ($now) { $now.Version } else { $null }
        BuiltIn    = [bool]($now -and $now.BuiltIn)
        ConfigHash = Get-LoadedConfigHash
        DnsTier    = $DnsTier
        Overlay    = $Overlay
        AttackLabels = $labels
        # Windows registers the built-in Sysmon's log at boot.
        RestartNeeded = [bool]($now -and -not (Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue))
    }
}
finally {
    foreach ($lock in $locks) { $lock.Dispose() }
    Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue -WhatIf:$false
}
