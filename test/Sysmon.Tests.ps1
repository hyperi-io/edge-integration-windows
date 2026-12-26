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
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '', Justification = 'Pester reads Levels and Detections at discovery.')]
param()

BeforeDiscovery {
    $Levels = 'low', 'medium', 'high'

    # Trigger and Match get one argument: Marker, unique to the test, and
    # ProcessId, the process that ran the trigger. Match gets the Event fields too.
    $Detections = @(
        @{
            Name    = 'account discovery: whoami'
            EventId = 1
            Fires   = 'low', 'medium', 'high'
            Trigger = { & "$env:SystemRoot\System32\whoami.exe" | Out-Null }
            Match   = { param($t) $t.Event.Image -like '*\whoami.exe' -and $t.Event.ParentProcessId -eq $t.ProcessId }
        }
        @{
            Name    = 'whoami keeps its ATT&CK tag'
            EventId = 1
            Fires   = 'low', 'medium', 'high'
            Trigger = { & "$env:SystemRoot\System32\whoami.exe" /groups | Out-Null }
            Match   = {
                param($t)
                $t.Event.Image -like '*\whoami.exe' -and $t.Event.ParentProcessId -eq $t.ProcessId -and
                $t.Event.CommandLine -like '*/groups*' -and $t.Event.RuleName -like '*T1033*'
            }
        }
        @{
            Name    = 'any other process start: label.exe'
            EventId = 1
            Fires   = 'medium', 'high'
            Trigger = { & "$env:SystemRoot\System32\label.exe" /? | Out-Null }
            Match   = { param($t) $t.Event.Image -like '*\label.exe' -and $t.Event.ParentProcessId -eq $t.ProcessId }
        }
        @{
            Name    = 'conhost.exe --headless running a command'
            EventId = 1
            Fires   = 'medium', 'high'
            Trigger = { & "$env:SystemRoot\System32\conhost.exe" --headless "$env:SystemRoot\System32\cmd.exe" /c exit }
            Match   = { param($t) $t.Event.Image -like '*\conhost.exe' -and $t.Event.CommandLine -like '*--headless*' -and $t.Event.ParentProcessId -eq $t.ProcessId }
        }
        @{
            Name    = 'raw disk read'
            EventId = 9
            Fires   = @('high')
            Trigger = {
                $disk = New-Object IO.FileStream('\\.\C:', [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
                try { [void]$disk.Read((New-Object byte[] 512), 0, 512) } finally { $disk.Dispose() }
            }
            Match   = { param($t) [int]$t.Event.ProcessId -eq $t.ProcessId }
        }
        @{
            Name    = 'driver file written'
            EventId = 29
            Fires   = 'low', 'medium', 'high'
            Trigger = {
                param($t)
                $path = Join-Path $env:TEMP "$($t.Marker).sys"
                Copy-Item -LiteralPath "$env:SystemRoot\System32\drivers\null.sys" -Destination $path
                Remove-Item -LiteralPath $path
            }
            Match   = { param($t) $t.Event.TargetFilename -like "*$($t.Marker).sys" }
        }
        @{
            Name    = 'persistence: file in the Startup folder'
            EventId = 11
            Fires   = 'low', 'medium', 'high'
            Trigger = {
                param($t)
                # GetFolderPath('Startup') is empty in an ssh session, which loads no shell folders.
                $startup = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'
                New-Item -ItemType Directory -Force -Path $startup | Out-Null
                $path = Join-Path $startup "$($t.Marker).bat"
                Set-Content -LiteralPath $path -Value 'rem probe'
                Remove-Item -LiteralPath $path
            }
            Match   = { param($t) $t.Event.TargetFilename -like "*$($t.Marker)*" }
        }
        @{
            Name    = 'HTML application written'
            EventId = 11
            Fires   = 'low', 'medium', 'high'
            Trigger = {
                param($t)
                $path = Join-Path $env:TEMP "$($t.Marker).hta"
                Set-Content -LiteralPath $path -Value '<html></html>'
                Remove-Item -LiteralPath $path
            }
            Match   = { param($t) $t.Event.TargetFilename -like "*$($t.Marker).hta" }
        }
        @{
            Name    = 'alternate data stream written'
            EventId = 15
            Fires   = 'low', 'medium', 'high'
            Trigger = {
                param($t)
                $path = Join-Path $env:TEMP "$($t.Marker).txt"
                Set-Content -LiteralPath $path -Value 'probe'
                Set-Content -LiteralPath $path -Stream 'hp' -Value 'probe'
                Remove-Item -LiteralPath $path
            }
            Match   = { param($t) $t.Event.TargetFilename -like "*$($t.Marker).txt:hp*" }
        }
        @{
            Name    = 'Image File Execution Options debugger, with its ATT&CK tag'
            EventId = 13
            Fires   = 'low', 'medium', 'high'
            Trigger = {
                param($t)
                $key = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$($t.Marker).exe"
                New-Item -Path $key -Force | Out-Null
                Set-ItemProperty -LiteralPath $key -Name Debugger -Value 'probe'
                Remove-Item -LiteralPath $key -Recurse
            }
            Match   = { param($t) $t.Event.TargetObject -like "*\$($t.Marker).exe\Debugger" -and $t.Event.RuleName -like '*T1546.012*' }
        }
        @{
            Name    = 'empty key that registers an antimalware provider'
            EventId = 12
            Fires   = 'low', 'medium', 'high'
            Trigger = {
                param($t)
                # Not a class id, so Windows loads nothing for it.
                $key = "HKLM:\SOFTWARE\Microsoft\AMSI\Providers\$($t.Marker)"
                New-Item -Path $key | Out-Null
                Remove-Item -LiteralPath $key
            }
            Match   = { param($t) $t.Event.TargetObject -like "*\AMSI\Providers\$($t.Marker)" -and $t.Event.EventType -eq 'CreateKey' }
        }
        @{
            Name    = 'any other empty key, which is excluded'
            EventId = 12
            Fires   = @()
            Trigger = {
                param($t)
                $key = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$($t.Marker).exe"
                New-Item -Path $key | Out-Null
                Remove-Item -LiteralPath $key
            }
            Match   = { param($t) $t.Event.TargetObject -like "*\$($t.Marker).exe" -and $t.Event.EventType -eq 'CreateKey' }
        }
        @{
            Name    = 'security service disabled, with its ATT&CK tag'
            EventId = 13
            Fires   = 'low', 'medium', 'high'
            Trigger = {
                param($t)
                # A made-up service whose name starts like Defender for Endpoint's, so no real one is touched.
                $key = "HKLM:\SYSTEM\CurrentControlSet\Services\Sense$($t.Marker)"
                New-Item -Path $key | Out-Null
                try { Set-ItemProperty -LiteralPath $key -Name Start -Value 4 -Type DWord }
                finally { Remove-Item -LiteralPath $key -Recurse }
            }
            Match   = { param($t) $t.Event.TargetObject -like "*\Sense$($t.Marker)\Start" -and $t.Event.RuleName -like '*T1685*' }
        }
        @{
            Name    = 'persistence: Run value named like an excluded one'
            EventId = 13
            Fires   = 'low', 'medium', 'high'
            Trigger = {
                param($t)
                $key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
                if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force | Out-Null }
                $name = "$($t.Marker)\services\BITS\Start"
                New-ItemProperty -LiteralPath $key -Name $name -Value 3 -PropertyType DWord | Out-Null
                Remove-ItemProperty -LiteralPath $key -Name $name
            }
            Match   = { param($t) $t.Event.TargetObject -like "*\$($t.Marker)\services\BITS\Start" -and $t.Event.RuleName -like '*T1547.001*' }
        }
        @{
            Name    = 'persistence: Run key value'
            EventId = 13
            Fires   = 'low', 'medium', 'high'
            Trigger = {
                param($t)
                $key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
                if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force | Out-Null }
                Set-ItemProperty -LiteralPath $key -Name $t.Marker -Value 'probe'
                Remove-ItemProperty -LiteralPath $key -Name $t.Marker
            }
            Match   = { param($t) $t.Event.TargetObject -like "*$($t.Marker)*" }
        }
        @{
            Name    = 'DNS query'
            EventId = 22
            Fires   = 'low', 'medium', 'high'
            Trigger = {
                param($t)
                Resolve-DnsName -Name "$($t.Marker).example.com" -ErrorAction SilentlyContinue | Out-Null
            }
            Match   = { param($t) $t.Event.QueryName -like "$($t.Marker)*" }
        }
        @{
            Name    = 'DNS query to a cloud service an attacker can use'
            EventId = 22
            Fires   = 'low', 'medium', 'high'
            Trigger = {
                param($t)
                Resolve-DnsName -Name "$($t.Marker).live.com" -ErrorAction SilentlyContinue | Out-Null
            }
            Match   = { param($t) $t.Event.QueryName -like "$($t.Marker).live.com" }
        }
        @{
            Name    = 'network connection from PowerShell'
            EventId = 3
            Fires   = 'low', 'medium', 'high'
            Trigger = {
                $client = New-Object Net.Sockets.TcpClient
                try { $client.Connect('1.1.1.1', 443) } finally { $client.Close() }
            }
            Match   = { param($t) $t.Event.DestinationIp -eq '1.1.1.1' -and $t.Event.ProcessId -eq $t.ProcessId }
        }
        @{
            Name    = 'any other network connection: curl.exe to port 443'
            EventId = 3
            Fires   = @('high')
            Trigger = {
                param($t)
                # Sysmon logs a completed connection only, so a host with no egress fails here, by name.
                $out = Join-Path $env:TEMP "$($t.Marker).txt"
                $curl = Start-Process -FilePath "$env:SystemRoot\System32\curl.exe" -ArgumentList '-s', '-o', 'NUL', '-m', '10', '-w', '%{time_connect}', 'https://1.1.1.1/' -NoNewWindow -Wait -PassThru -RedirectStandardOutput $out
                $connect = Get-Content -LiteralPath $out -Raw
                Remove-Item -LiteralPath $out
                if ([double]::Parse($connect, [Globalization.CultureInfo]::InvariantCulture) -eq 0) {
                    throw "no TCP connection to 1.1.1.1:443 (curl exit $($curl.ExitCode))"
                }
                $t.CurlId = $curl.Id
            }
            # By process ID: Sysmon logs the connection after curl exits and can then name the image '<unknown process>'.
            Match   = { param($t) $t.Event.DestinationIp -eq '1.1.1.1' -and $t.Event.ProcessId -eq $t.CurlId }
        }
        @{
            Name    = 'task scheduler library loaded, with its ATT&CK tag'
            EventId = 7
            Fires   = 'low', 'medium', 'high'
            Trigger = {
                param($t)
                $task = Start-Process -FilePath "$env:SystemRoot\System32\schtasks.exe" -ArgumentList '/query', '/tn', $t.Marker -WindowStyle Hidden -Wait -PassThru
                $t.TaskId = $task.Id
            }
            Match   = {
                param($t)
                $t.Event.ImageLoaded -like '*\taskschd.dll' -and $t.Event.ProcessId -eq $t.TaskId -and $t.Event.RuleName -like '*T1053*'
            }
        }
        @{
            Name    = '.NET runtime loaded by PowerShell, which is excluded'
            EventId = 7
            Fires   = @()
            Trigger = {
                param($t)
                $since = (Get-Date).AddSeconds(-1)
                $t.ShellIds = foreach ($folder in 'System32', 'SysWOW64') {
                    $shell = Start-Process -FilePath "$env:SystemRoot\$folder\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList '-NoProfile', '-Command', 'exit' -WindowStyle Hidden -Wait -PassThru
                    $shell.Id
                }
                # PowerShell loads its own library, which is logged, after the runtime. Once that event is here, so is any the exclusion missed.
                foreach ($id in $t.ShellIds) {
                    $match = { param($s) $s.Event.ProcessId -eq $s.ShellId -and $s.Event.ImageLoaded -match '\\System\.Management\.Automation(\.ni)?\.dll$' }
                    $loaded = Get-SysmonEvent -Id 7 -Since $since -Match $match -Test @{ ShellId = $id } -WaitSeconds 20
                    if (-not $loaded) { throw "Sysmon logged no load of PowerShell's own library by process $id" }
                }
            }
            Match   = {
                param($t)
                $t.Event.ProcessId -in $t.ShellIds -and
                ($t.Event.RuleName -like '*T1055*' -or $t.Event.ImageLoaded -match '\\(mscoree|mscoreeis?|clr|clrjit|mscorlib(\.ni)?)\.dll$')
            }
        }
        @{
            Name    = 'named pipe with a RemCom name'
            EventId = 17
            Fires   = 'low', 'medium', 'high'
            Trigger = {
                param($t)
                $pipe = New-Object IO.Pipes.NamedPipeServerStream("remcom_$($t.Marker)")
                $pipe.Dispose()
            }
            Match   = { param($t) $t.Event.PipeName -like "*remcom_$($t.Marker)*" }
        }
        @{
            Name    = 'named pipe with a Cobalt Strike default name'
            EventId = 17
            Fires   = 'low', 'medium', 'high'
            Trigger = {
                param($t)
                $pipe = New-Object IO.Pipes.NamedPipeServerStream("msagent_$($t.Marker)")
                $pipe.Dispose()
            }
            Match   = { param($t) $t.Event.PipeName -like "*msagent_$($t.Marker)*" }
        }
    )
}

BeforeAll {
    $script:Sysmon = Join-Path $PSScriptRoot '..\sysmon'
    $script:Installer = Join-Path $script:Sysmon 'Install-HyperiSysmon.ps1'
    $script:Log = 'Microsoft-Windows-Sysmon/Operational'

    function Get-SysmonEvent {
        # Returns the fields of the first matching event logged since a time, or $null.
        param([int]$Id, [datetime]$Since, [scriptblock]$Match, [hashtable]$Test, [int]$WaitSeconds)

        # Get-WinEvent formats messages, which maps Sysmon64.exe into this process until GC and blocks a reinstall.
        $xpath = "*[System[EventID=$Id and TimeCreated[@SystemTime>='$($Since.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture))']]]"
        $query = New-Object Diagnostics.Eventing.Reader.EventLogQuery($script:Log, 'LogName', $xpath)
        $deadline = (Get-Date).AddSeconds($WaitSeconds)
        do {
            $records = @()
            try {
                $reader = New-Object Diagnostics.Eventing.Reader.EventLogReader($query)
                try {
                    while ($null -ne ($record = $reader.ReadEvent())) {
                        try { $records += [xml]$record.ToXml() } finally { $record.Dispose() }
                    }
                }
                finally { $reader.Dispose() }
            }
            catch {
                # The log is missing until Sysmon's first install registers it.
                if ($_.Exception.GetBaseException() -isnot [Diagnostics.Eventing.Reader.EventLogNotFoundException]) { throw }
            }
            foreach ($xml in $records) {
                $fields = @{}
                foreach ($data in $xml.Event.EventData.Data) {
                    $fields[$data.Name] = $data.'#text'
                }
                if (& $Match (@{ Event = $fields } + $Test)) { return $fields }
            }
            Start-Sleep -Milliseconds 500
        } while ((Get-Date) -lt $deadline)
        return $null
    }

    function Install-Sysmon {
        # sysmon -c returns before the service applies the rules, which it logs as event 16.
        param([hashtable]$Arguments)
        $since = (Get-Date).AddSeconds(-1)
        $result = & $script:Installer @Arguments -AcceptEula
        if ($result.Action -ne 'Unchanged') {
            $clock = [Diagnostics.Stopwatch]::StartNew()
            $match = { param($t) "$($t.Event.ConfigurationFileHash)" -match $t.Hash }
            $applied = Get-SysmonEvent -Id 16 -Since $since -Match $match -Test @{ Hash = $result.ConfigHash } -WaitSeconds 30
            if (-not $applied) { throw "Sysmon logged no event 16 for config $($result.ConfigHash) in 30 s" }
            Write-Information -InformationAction Continue "Sysmon event 16 for $($result.ConfigHash.Substring(0, 12)): after $($clock.ElapsedMilliseconds) ms"
        }
        return $result
    }
}

Describe 'Install-HyperiSysmon' {
    It 'stops without -AcceptEula' {
        { & $script:Installer -ConfigPath (Join-Path $script:Sysmon 'hyperi-sysmon-low.xml') } |
            Should -Throw '*-AcceptEula*'
    }

    It 'previews under -WhatIf, changes nothing and leaves no staging folder' {
        $temp = Join-Path $env:SystemRoot 'Temp'
        $before = @(Get-ChildItem -LiteralPath $temp -Filter 'hyperi-sysmon-*' -Directory).Count
        $service = [bool](Get-CimInstance -ClassName Win32_Service -Filter "Name='Sysmon64'")
        $result = & $script:Installer -ConfigPath (Join-Path $script:Sysmon 'hyperi-sysmon-low.xml') -Overlay dc -AcceptEula -WhatIf
        $result.Action | Should -Be 'Unchanged'
        @(Get-ChildItem -LiteralPath $temp -Filter 'hyperi-sysmon-*' -Directory).Count | Should -Be $before
        [bool](Get-CimInstance -ClassName Win32_Service -Filter "Name='Sysmon64'") | Should -Be $service
    }
}

Describe 'level <_>' -ForEach $Levels {
    BeforeAll {
        $script:Level = $_
        $script:Config = Join-Path $script:Sysmon "hyperi-sysmon-$_.xml"
        $script:Applied = Install-Sysmon @{ ConfigPath = $script:Config }
    }

    It 'loads the config' {
        $script:Applied.Action | Should -BeIn 'Installed', 'ConfigUpdated'
        $script:Applied.ConfigHash | Should -Be (Get-FileHash -LiteralPath $script:Config -Algorithm SHA256).Hash
    }

    It 'changes nothing on a second run' {
        (& $script:Installer -ConfigPath $script:Config -AcceptEula).Action | Should -Be 'Unchanged'
    }

    It 'lets Event Log Readers read the Sysmon channel, so WEF can forward it' {
        # WEF reads as NETWORK SERVICE, which the client GPO adds to Event Log Readers (ER, S-1-5-32-573).
        $access = (& wevtutil.exe gl Microsoft-Windows-Sysmon/Operational | Select-String 'channelAccess:').ToString()
        $access | Should -Match '\(A;[^;]*;[^;]*;[^;]*;[^;]*;(ER|S-1-5-32-573)\)'
    }

    It '<Name>' -ForEach $Detections {
        $test = @{ Marker = 'hp' + [guid]::NewGuid().ToString('N').Substring(0, 12); ProcessId = $PID }
        $since = (Get-Date).AddSeconds(-1)
        & $Trigger $test

        if ($script:Level -in $Fires) {
            $found = Get-SysmonEvent -Id $EventId -Since $since -Match $Match -Test $test -WaitSeconds 20
            $found | Should -Not -BeNullOrEmpty -Because "level $($script:Level) should log event $EventId"
        }
        else {
            $found = Get-SysmonEvent -Id $EventId -Since $since -Match $Match -Test $test -WaitSeconds 6
            $found | Should -BeNullOrEmpty -Because "level $($script:Level) should not log event $EventId, and logged $($found | Out-String)"
        }
    }
}

Describe 'DNS tier <_> at medium' -ForEach 'targeted', 'standard', 'full' {
    BeforeAll {
        $script:Tier = $_
        $applied = Install-Sysmon @{ ConfigPath = (Join-Path $script:Sysmon 'hyperi-sysmon-medium.xml'); DnsTier = $_ }
        $script:TierApplied = $applied
    }

    It 'loads the composed config' {
        $script:TierApplied.DnsTier | Should -Be $script:Tier
        $script:TierApplied.Action | Should -BeIn 'Installed', 'ConfigUpdated'
    }

    It 'logs or skips a lookup by curl.exe' {
        $marker = 'hp' + [guid]::NewGuid().ToString('N').Substring(0, 12)
        $since = (Get-Date).AddSeconds(-1)
        & "$env:SystemRoot\System32\curl.exe" -s -o NUL -m 5 "https://$marker.example.com/"
        $match = { param($t) $t.Event.QueryName -like "$($t.Marker)*" -and $t.Event.Image -like '*\curl.exe' }
        $found = Get-SysmonEvent -Id 22 -Since $since -Match $match -Test @{ Marker = $marker } -WaitSeconds 15
        if ($script:Tier -eq 'targeted') { $found | Should -BeNullOrEmpty } else { $found | Should -Not -BeNullOrEmpty }
    }

    It 'logs a lookup by PowerShell' {
        $marker = 'hp' + [guid]::NewGuid().ToString('N').Substring(0, 12)
        $since = (Get-Date).AddSeconds(-1)
        Resolve-DnsName -Name "$marker.example.com" -ErrorAction SilentlyContinue | Out-Null
        $match = { param($t) $t.Event.QueryName -like "$($t.Marker)*" }
        Get-SysmonEvent -Id 22 -Since $since -Match $match -Test @{ Marker = $marker } -WaitSeconds 20 | Should -Not -BeNullOrEmpty
    }
}

Describe 'domain controller overlay at low' {
    BeforeAll {
        $script:OverlayApplied = Install-Sysmon @{ ConfigPath = (Join-Path $script:Sysmon 'hyperi-sysmon-low.xml'); Overlay = 'dc' }
    }

    It 'loads the composed config' {
        $script:OverlayApplied.Overlay | Should -Be 'dc'
        $script:OverlayApplied.Action | Should -BeIn 'Installed', 'ConfigUpdated'
    }

    It 'logs a raw disk read, which low alone skips' {
        $since = (Get-Date).AddSeconds(-1)
        $disk = New-Object IO.FileStream('\\.\C:', [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        try { [void]$disk.Read((New-Object byte[] 512), 0, 512) } finally { $disk.Dispose() }
        $match = { param($t) [int]$t.Event.ProcessId -eq $t.ProcessId }
        Get-SysmonEvent -Id 9 -Since $since -Match $match -Test @{ ProcessId = $PID } -WaitSeconds 20 | Should -Not -BeNullOrEmpty
    }

    It 'logs a copy of ntds.dit' {
        $marker = 'hp' + [guid]::NewGuid().ToString('N').Substring(0, 12)
        $path = Join-Path $env:TEMP "$marker.ntds.dit"
        $since = (Get-Date).AddSeconds(-1)
        Set-Content -LiteralPath $path -Value 'probe'
        Remove-Item -LiteralPath $path
        $match = { param($t) $t.Event.TargetFilename -like "*$($t.Marker).ntds.dit" -and $t.Event.RuleName -like '*T1003.003*' }
        Get-SysmonEvent -Id 11 -Since $since -Match $match -Test @{ Marker = $marker } -WaitSeconds 20 | Should -Not -BeNullOrEmpty
    }
}

Describe '<Name> overlay at low' -ForEach @(
    @{ Name = 'webserver'; Parent = 'w3wp.exe' }
    @{ Name = 'sql'; Parent = 'sqlservr.exe' }
) {
    BeforeAll {
        $script:OverlayApplied = Install-Sysmon @{ ConfigPath = (Join-Path $script:Sysmon 'hyperi-sysmon-low.xml'); Overlay = $Name }
        # A copy of cmd.exe under the server's image name stands in for the server.
        $script:Folder = Join-Path $env:SystemDrive ('hp' + [guid]::NewGuid().ToString('N').Substring(0, 12))
        New-Item -ItemType Directory -Path $script:Folder | Out-Null
        $script:Server = Join-Path $script:Folder $Parent
        Copy-Item -LiteralPath "$env:SystemRoot\System32\cmd.exe" -Destination $script:Server
    }

    AfterAll { Remove-Item -LiteralPath $script:Folder -Recurse -Force }

    It 'loads the composed config' {
        $script:OverlayApplied.Overlay | Should -Be $Name
        $script:OverlayApplied.Action | Should -BeIn 'Installed', 'ConfigUpdated'
    }

    It 'logs a process <Parent> starts, which low alone skips' {
        $since = (Get-Date).AddSeconds(-1)
        & $script:Server /c "$env:SystemRoot\System32\label.exe /?" | Out-Null
        $match = { param($t) $t.Event.Image -like '*\label.exe' -and $t.Event.ParentImage -eq $t.Server }
        Get-SysmonEvent -Id 1 -Since $since -Match $match -Test @{ Server = $script:Server } -WaitSeconds 20 | Should -Not -BeNullOrEmpty
    }

    It 'logs an executable <Parent> writes' {
        $target = Join-Path $script:Folder ('hp' + [guid]::NewGuid().ToString('N').Substring(0, 12) + '.exe')
        $since = (Get-Date).AddSeconds(-1)
        & $script:Server /c copy /y "$env:SystemRoot\System32\label.exe" $target | Out-Null
        $match = { param($t) $t.Event.TargetFilename -eq $t.Target -and $t.Event.Image -eq $t.Server }
        Get-SysmonEvent -Id 29 -Since $since -Match $match -Test @{ Target = $target; Server = $script:Server } -WaitSeconds 20 | Should -Not -BeNullOrEmpty
    }
}

Describe 'Install-HyperiSysmon repairs a Rules value edited in the registry' {
    BeforeAll {
        $script:Parameters = 'HKLM:\SYSTEM\CurrentControlSet\Services\SysmonDrv\Parameters'
        $low = Join-Path $script:Sysmon 'hyperi-sysmon-low.xml'
        $script:High = Join-Path $script:Sysmon 'hyperi-sysmon-high.xml'
        & $script:Installer -ConfigPath $low -AcceptEula | Out-Null
        $script:LowRules = (Get-ItemProperty -LiteralPath $script:Parameters -Name Rules).Rules
        & $script:Installer -ConfigPath $script:High -AcceptEula | Out-Null
        $script:HighRules = (Get-ItemProperty -LiteralPath $script:Parameters -Name Rules).Rules
        Set-ItemProperty -LiteralPath $script:Parameters -Name Rules -Value ([byte[]]$script:LowRules) -Type Binary
    }

    It 'leaves ConfigHash unchanged when Rules is edited' {
        (Get-ItemProperty -LiteralPath $script:Parameters -Name ConfigHash).ConfigHash |
            Should -Be ('SHA256=' + (Get-FileHash -LiteralPath $script:High -Algorithm SHA256).Hash)
    }

    It 'reloads the config on the next run' {
        (& $script:Installer -ConfigPath $script:High -AcceptEula).Action | Should -Be 'ConfigUpdated'
        $now = [byte[]](Get-ItemProperty -LiteralPath $script:Parameters -Name Rules).Rules
        [Convert]::ToBase64String($now) | Should -Be ([Convert]::ToBase64String([byte[]]$script:HighRules))
    }
}

Describe 'Install-HyperiSysmon records what it loaded' {
    It 'writes ConfigFileHash, DnsTier and Overlay for deployment tools' {
        $config = Join-Path $script:Sysmon 'hyperi-sysmon-low.xml'
        & $script:Installer -ConfigPath $config -DnsTier full -Overlay sql, dc -AcceptEula | Out-Null
        $state = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\HyperI\Sysmon'
        $state.ConfigFileHash | Should -Be (Get-FileHash -LiteralPath $config -Algorithm SHA256).Hash
        $state.DnsTier | Should -Be 'full'
        $state.Overlay | Should -Be 'dc,sql'
    }
}

Describe 'Install-HyperiSysmon when a step fails' {
    BeforeAll {
        # Its functions alone, without running it.
        $ast = [Management.Automation.Language.Parser]::ParseFile($script:Installer, [ref]$null, [ref]$null)
        foreach ($function in $ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] }, $false)) { . ([scriptblock]::Create($function.Extent.Text)) }
        $script:Work = Join-Path $env:SystemRoot ('Temp\hp' + [guid]::NewGuid().ToString('N').Substring(0, 12))
        New-Item -ItemType Directory -Path $script:Work | Out-Null
        $script:Broken = Join-Path $script:Work 'broken.cmd'
        Set-Content -LiteralPath $script:Broken -Value '@echo the driver is blocked', '@exit /b 5'
        $script:Low = Join-Path $script:Sysmon 'hyperi-sysmon-low.xml'
        # Read by the installer's own Get-LoadedConfigHash.
        $script:DriverParameters = 'HKLM:\SYSTEM\CurrentControlSet\Services\SysmonDrv\Parameters'
    }

    AfterAll { Remove-Item -LiteralPath $script:Work -Recurse -Force }

    It 'puts the old Sysmon back when the new one does not install' {
        & $script:Installer -ConfigPath $script:Low -AcceptEula | Out-Null
        $installed = Get-InstalledSysmon
        $previous = Copy-InstalledSysmon -Path $installed.Path -Staging $script:Work
        Invoke-Sysmon -Path $installed.Path -Arguments '-accepteula', '-u'
        Get-InstalledSysmon | Should -BeNullOrEmpty
        { Invoke-SysmonInstall -Path $script:Broken -Config $script:Low -Previous $previous } | Should -Throw "*$($installed.Version) is back*the driver is blocked*"
        (Get-Service -Name $installed.Name).Status | Should -Be 'Running'
        (Get-InstalledSysmon).Version | Should -Be $installed.Version
        Get-LoadedConfigHash | Should -Be (Get-FileHash -LiteralPath $script:Low -Algorithm SHA256).Hash
    }

    It 'says so when neither installs' {
        { Invoke-SysmonInstall -Path $script:Broken -Config $script:Low -Previous $script:Broken } | Should -Throw '*has no Sysmon*'
    }

    It 'fails a first install as it did' {
        { Invoke-SysmonInstall -Path $script:Broken -Config $script:Low } | Should -Throw '*exited 5*the driver is blocked*'
    }

    It '<What> where Sysmon can''t delete its service and Windows says <Code>' -ForEach @(
        @{ What = 'finishes'; Code = 0; Said = '' }
        @{ What = 'finishes'; Code = 1060; Said = '' }
        @{ What = 'names what to do'; Code = 1072; Said = '*holds it open*restart*' }
        @{ What = 'fails'; Code = 5; Said = '*exited 1*DeleteService failed*' }
    ) {
        $half = Join-Path $script:Work 'half.cmd'
        Set-Content -LiteralPath $half -Value '@echo DeleteService failed', '@exit /b 1'
        $asked = @{ Delete = @(); Answer = $Code }
        Set-Item -Path 'function:sc.exe' -Value { if ($args[0] -eq 'delete') { $asked.Delete += $args[1]; cmd.exe /c "exit $($asked.Answer)" } else { cmd.exe /c 'exit 1060' } }.GetNewClosure()
        Set-Item -Path 'function:Start-Sleep' -Value {}
        $run = { Invoke-Sysmon -Path $half -Arguments '-accepteula', '-u' }
        if ($Said) { $run | Should -Throw $Said } else { $run | Should -Not -Throw }
        $asked.Delete | Should -Be 'half'
    }
}

Describe 'Install-HyperiSysmon -Uninstall' {
    BeforeAll {
        $script:Removed = & $script:Installer -Uninstall
    }

    It 'uninstalls Sysmon and its driver' {
        $script:Removed.Action | Should -Be 'Uninstalled'
        Get-CimInstance -ClassName Win32_Service -Filter "Name='Sysmon64'" | Should -BeNullOrEmpty
        Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\SysmonDrv' | Should -BeFalse
    }

    It 'removes what it recorded' {
        Test-Path -LiteralPath 'HKLM:\SOFTWARE\HyperI\Sysmon' | Should -BeFalse
    }

    It 'reports NotInstalled when run again' {
        (& $script:Installer -Uninstall).Action | Should -Be 'NotInstalled'
    }
}

Describe 'Install-HyperiSysmon from a folder an administrator names' {
    BeforeAll {
        $script:Source = Join-Path $env:SystemRoot ('Temp\hp' + [guid]::NewGuid().ToString('N').Substring(0, 12))
        New-Item -ItemType Directory -Path $script:Source | Out-Null
        $zip = Join-Path $script:Source 'Sysmon.zip'
        Invoke-WebRequest -Uri 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile $zip -UseBasicParsing
        Expand-Archive -LiteralPath $zip -DestinationPath $script:Source
        Remove-Item -LiteralPath $zip
        $script:FromFolder = & $script:Installer -ConfigPath (Join-Path $script:Sysmon 'hyperi-sysmon-low.xml') -SysmonSource $script:Source -AcceptEula
    }

    AfterAll {
        & $script:Installer -Uninstall | Out-Null
        Remove-Item -LiteralPath $script:Source -Recurse -Force
    }

    It 'installs Sysmon from the folder' {
        $script:FromFolder.Action | Should -Be 'Installed'
        Get-CimInstance -ClassName Win32_Service -Filter "Name='Sysmon64'" | Should -Not -BeNullOrEmpty
    }

    It 'refuses another Microsoft program named Sysmon64.exe' {
        $impostor = Join-Path $env:SystemRoot ('Temp\hp' + [guid]::NewGuid().ToString('N').Substring(0, 12))
        New-Item -ItemType Directory -Path $impostor | Out-Null
        try {
            Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') -Destination (Join-Path $impostor 'Sysmon64.exe')
            { & $script:Installer -ConfigPath (Join-Path $script:Sysmon 'hyperi-sysmon-medium.xml') -SysmonSource $impostor -AcceptEula } | Should -Throw '*not Sysinternals Sysmon*'
            (Get-CimInstance -ClassName Win32_Service -Filter "Name='Sysmon64'").PathName | Should -BeLike '*\Sysmon64.exe*'
        }
        finally { Remove-Item -LiteralPath $impostor -Recurse -Force }
    }
}

BeforeDiscovery {
    $HasBuiltInSysmon = [bool](Get-WindowsOptionalFeature -Online -FeatureName Sysmon -ErrorAction SilentlyContinue)
}

Describe "Install-HyperiSysmon where Windows' built-in Sysmon runs" -Skip:(-not $HasBuiltInSysmon) {
    BeforeAll {
        # Built-in Sysmon will not enable beside the Sysinternals one, which the tests above removed.
        Enable-WindowsOptionalFeature -Online -FeatureName Sysmon -NoRestart | Out-Null
        $ErrorActionPreference = 'Continue'
        & "$env:SystemRoot\System32\sysmon.exe" -accepteula -i 2>&1 | Out-Null
        $script:OnBuiltIn = & $script:Installer -ConfigPath (Join-Path $script:Sysmon 'hyperi-sysmon-low.xml') -AcceptEula
    }

    AfterAll {
        & $script:Installer -Uninstall | Out-Null
    }

    It 'loads the config into it' {
        $script:OnBuiltIn.BuiltIn | Should -BeTrue
        $script:OnBuiltIn.Action | Should -Be 'ConfigUpdated'
    }

    It 'leaves it in place and installs no Sysinternals Sysmon' {
        (Get-CimInstance -ClassName Win32_Service -Filter "Name='Sysmon'").PathName | Should -BeLike '*\system32\sysmon.exe*'
        Get-CimInstance -ClassName Win32_Service -Filter "Name='Sysmon64'" | Should -BeNullOrEmpty
    }
}
