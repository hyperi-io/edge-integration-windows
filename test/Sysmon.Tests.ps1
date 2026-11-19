<#
.SYNOPSIS
Installs Sysmon with each level's config and fires the detections.

.DESCRIPTION
Runs on a disposable Windows host as administrator: a CI runner or a lab VM.
It installs Sysmon from Microsoft, which accepts the Sysinternals licence
terms for whoever runs it, and leaves Sysmon installed.

Each detection names the Sysmon event it expects, the levels it must fire at
and the levels it must stay silent at.
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator

BeforeDiscovery {
    $Levels = 'low', 'medium', 'high'

    # Trigger runs with a marker unique to the test. Match gets the event's
    # fields, the marker and the id of the process that ran the trigger.
    $Detections = @(
        @{
            Name    = 'account discovery: whoami'
            EventId = 1
            Fires   = 'low', 'medium', 'high'
            Trigger = { & "$env:SystemRoot\System32\whoami.exe" | Out-Null }
            Match   = { param($e, $marker, $id) $e.Image -like '*\whoami.exe' -and $e.ParentProcessId -eq $id }
        }
        @{
            Name    = 'any other process start: label.exe'
            EventId = 1
            Fires   = 'medium', 'high'
            Trigger = { & "$env:SystemRoot\System32\label.exe" /? | Out-Null }
            Match   = { param($e, $marker, $id) $e.Image -like '*\label.exe' -and $e.ParentProcessId -eq $id }
        }
        @{
            Name    = 'persistence: file in the Startup folder'
            EventId = 11
            Fires   = 'low', 'medium', 'high'
            Trigger = {
                param($marker)
                $path = Join-Path ([Environment]::GetFolderPath('Startup')) "$marker.bat"
                Set-Content -LiteralPath $path -Value 'rem probe'
                Remove-Item -LiteralPath $path
            }
            Match   = { param($e, $marker) $e.TargetFilename -like "*$marker*" }
        }
        @{
            Name    = 'persistence: Run key value'
            EventId = 13
            Fires   = 'low', 'medium', 'high'
            Trigger = {
                param($marker)
                $key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
                Set-ItemProperty -LiteralPath $key -Name $marker -Value 'probe'
                Remove-ItemProperty -LiteralPath $key -Name $marker
            }
            Match   = { param($e, $marker) $e.TargetObject -like "*$marker*" }
        }
        @{
            Name    = 'DNS query'
            EventId = 22
            Fires   = 'low', 'medium', 'high'
            Trigger = {
                param($marker)
                Resolve-DnsName -Name "$marker.example.com" -ErrorAction SilentlyContinue | Out-Null
            }
            Match   = { param($e, $marker) $e.QueryName -like "$marker*" }
        }
        @{
            Name    = 'network connection from PowerShell'
            EventId = 3
            Fires   = 'low', 'medium', 'high'
            Trigger = {
                $client = New-Object Net.Sockets.TcpClient
                try { $client.Connect('1.1.1.1', 443) } finally { $client.Close() }
            }
            Match   = { param($e, $marker, $id) $e.DestinationIp -eq '1.1.1.1' -and $e.ProcessId -eq $id }
        }
        @{
            Name    = 'named pipe with a Cobalt Strike default name'
            EventId = 17
            Fires   = 'low', 'medium', 'high'
            Trigger = {
                param($marker)
                $pipe = New-Object IO.Pipes.NamedPipeServerStream("msagent_$marker")
                $pipe.Dispose()
            }
            Match   = { param($e, $marker) $e.PipeName -like "*msagent_$marker*" }
        }
    )
}

BeforeAll {
    $script:Sysmon = Join-Path $PSScriptRoot '..\sysmon'
    $script:Installer = Join-Path $script:Sysmon 'Install-HyperiSysmon.ps1'
    $script:Log = 'Microsoft-Windows-Sysmon/Operational'

    function Get-SysmonEvent {
        # Returns the fields of the first matching event logged since a time, or $null.
        param([int]$Id, [datetime]$Since, [scriptblock]$Match, [string]$Marker, [int]$ProcessId, [int]$WaitSeconds)

        $deadline = (Get-Date).AddSeconds($WaitSeconds)
        do {
            $filter = @{ LogName = $script:Log; Id = $Id; StartTime = $Since }
            foreach ($record in @(Get-WinEvent -FilterHashtable $filter -ErrorAction SilentlyContinue)) {
                $fields = @{}
                foreach ($data in ([xml]$record.ToXml()).Event.EventData.Data) {
                    $fields[$data.Name] = $data.'#text'
                }
                if (& $Match $fields $Marker $ProcessId) { return $fields }
            }
            Start-Sleep -Milliseconds 500
        } while ((Get-Date) -lt $deadline)
        return $null
    }
}

Describe 'Install-HyperiSysmon' {
    It 'stops without -AcceptEula' {
        { & $script:Installer -ConfigPath (Join-Path $script:Sysmon 'hyperi-sysmon-low.xml') } |
            Should -Throw '*-AcceptEula*'
    }
}

Describe 'level <_>' -ForEach $Levels {
    BeforeAll {
        $script:Level = $_
        $script:Config = Join-Path $script:Sysmon "hyperi-sysmon-$_.xml"
        $script:Applied = & $script:Installer -ConfigPath $script:Config -AcceptEula
    }

    It 'loads the config' {
        $script:Applied.Action | Should -BeIn 'Installed', 'ConfigUpdated'
        $script:Applied.ConfigHash | Should -Be (Get-FileHash -LiteralPath $script:Config -Algorithm SHA256).Hash
    }

    It 'changes nothing on a second run' {
        (& $script:Installer -ConfigPath $script:Config -AcceptEula).Action | Should -Be 'Unchanged'
    }

    It '<Name>' -ForEach $Detections {
        $marker = 'hp' + [guid]::NewGuid().ToString('N').Substring(0, 12)
        $since = (Get-Date).AddSeconds(-1)
        & $Trigger $marker

        if ($script:Level -in $Fires) {
            $found = Get-SysmonEvent -Id $EventId -Since $since -Match $Match -Marker $marker -ProcessId $PID -WaitSeconds 20
            $found | Should -Not -BeNullOrEmpty -Because "level $($script:Level) should log event $EventId"
        }
        else {
            $found = Get-SysmonEvent -Id $EventId -Since $since -Match $Match -Marker $marker -ProcessId $PID -WaitSeconds 6
            $found | Should -BeNullOrEmpty -Because "level $($script:Level) should not log event $EventId"
        }
    }
}
