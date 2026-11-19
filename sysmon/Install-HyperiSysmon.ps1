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
Where Sysmon comes from: the URL of Sysmon.zip, or a path to Sysmon.zip, to the
Sysmon executable, or to a folder that holds it. The default is Microsoft's
download URL.

.PARAMETER AcceptEula
Accept the Sysinternals licence terms on behalf of the organisation that runs
this host.

.OUTPUTS
An object with Action (Installed, Upgraded, ConfigUpdated or Unchanged), the
Sysmon Version and the ConfigHash now loaded.

.EXAMPLE
.\Install-HyperiSysmon.ps1 -ConfigPath .\hyperi-sysmon-medium.xml -AcceptEula

.EXAMPLE
.\Install-HyperiSysmon.ps1 -ConfigPath .\hyperi-sysmon-medium.xml -SysmonSource \\files\tools\Sysmon -AcceptEula
#>
#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [string]$ConfigPath,

    [string]$SysmonSource = 'https://download.sysinternals.com/files/Sysmon.zip',

    [switch]$AcceptEula
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$LicenceUrl = 'https://learn.microsoft.com/sysinternals/license-terms'
$DriverParameters = 'HKLM:\SYSTEM\CurrentControlSet\Services\SysmonDrv\Parameters'

function Get-SysmonExecutableName {
    if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { return 'Sysmon64a.exe' }
    if ([Environment]::Is64BitOperatingSystem) { return 'Sysmon64.exe' }
    return 'Sysmon.exe'
}

function Get-SysmonSourceExecutable {
    # Returns the path of the Sysmon executable from a URL, a zip, a folder or the file itself.
    param([string]$Source, [string]$Name, [string]$WorkDirectory)

    if ($Source -match '^https?://') {
        $archive = Join-Path $WorkDirectory 'Sysmon.zip'
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri $Source -OutFile $archive -UseBasicParsing
        $Source = $archive
    }
    if (-not (Test-Path -LiteralPath $Source)) {
        throw "Sysmon source not found: $Source"
    }
    if ((Get-Item -LiteralPath $Source).PSIsContainer) {
        return Join-Path $Source $Name
    }
    if ([IO.Path]::GetExtension($Source) -eq '.zip') {
        Expand-Archive -LiteralPath $Source -DestinationPath $WorkDirectory -Force
        return Join-Path $WorkDirectory $Name
    }
    return $Source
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
}

function Get-InstalledSysmon {
    # Returns the installed Sysmon's service name, executable and version, or $null.
    foreach ($name in 'Sysmon64', 'Sysmon64a', 'Sysmon') {
        $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$name'"
        if ($service) {
            $path = $service.PathName.Trim('"')
            return [pscustomobject]@{
                Name    = $name
                Path    = $path
                Version = [version](Get-Item -LiteralPath $path).VersionInfo.FileVersion
            }
        }
    }
    return $null
}

function Get-LoadedConfigHash {
    # Sysmon records the hash of the config it loaded as SHA256=<hex>.
    $value = Get-ItemProperty -LiteralPath $DriverParameters -Name ConfigHash -ErrorAction SilentlyContinue
    if ($value) { return ($value.ConfigHash -replace '^SHA256=', '').ToUpperInvariant() }
    return ''
}

function Invoke-Sysmon {
    param([string]$Path, [string[]]$Arguments)

    # Sysmon prints its banner on stderr, which 'Stop' would turn into a failure.
    $ErrorActionPreference = 'Continue'
    $output = & $Path @Arguments 2>&1 | ForEach-Object { "$_" }
    if ($LASTEXITCODE -ne 0) {
        throw "$Path $($Arguments -join ' ') exited $LASTEXITCODE`n$($output -join "`n")"
    }
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an elevated session: installing Sysmon needs administrator rights.'
}
if (-not $AcceptEula) {
    throw "Sysmon is licensed by Microsoft under the Sysinternals licence terms: $LicenceUrl`nRead them, then pass -AcceptEula to accept them for your organisation."
}

$config = (Resolve-Path -LiteralPath $ConfigPath).Path
$wanted = (Get-FileHash -LiteralPath $config -Algorithm SHA256).Hash.ToUpperInvariant()
$work = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName())
New-Item -ItemType Directory -Path $work | Out-Null

try {
    $source = Get-SysmonSourceExecutable -Source $SysmonSource -Name (Get-SysmonExecutableName) -WorkDirectory $work
    Assert-MicrosoftSigned -Path $source
    $sourceVersion = [version](Get-Item -LiteralPath $source).VersionInfo.FileVersion
    $installed = Get-InstalledSysmon
    $action = 'Unchanged'

    if (-not $installed) {
        if ($PSCmdlet.ShouldProcess("Sysmon $sourceVersion", 'Install')) {
            Invoke-Sysmon -Path $source -Arguments '-accepteula', '-i', $config
            $action = 'Installed'
        }
    }
    elseif ($sourceVersion -gt $installed.Version) {
        if ($PSCmdlet.ShouldProcess("Sysmon $($installed.Version) to $sourceVersion", 'Upgrade')) {
            Invoke-Sysmon -Path $installed.Path -Arguments '-accepteula', '-u'
            Invoke-Sysmon -Path $source -Arguments '-accepteula', '-i', $config
            $action = 'Upgraded'
        }
    }
    elseif ((Get-LoadedConfigHash) -ne $wanted) {
        if ($PSCmdlet.ShouldProcess($config, 'Load config')) {
            Invoke-Sysmon -Path $installed.Path -Arguments '-accepteula', '-c', $config
            $action = 'ConfigUpdated'
        }
    }

    $now = Get-InstalledSysmon
    [pscustomobject]@{
        Action     = $action
        Version    = if ($now) { $now.Version } else { $null }
        ConfigHash = Get-LoadedConfigHash
    }
}
finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
