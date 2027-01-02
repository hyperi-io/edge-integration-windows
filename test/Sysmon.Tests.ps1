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
    $Overlays = foreach ($file in Get-ChildItem -Path (Join-Path $PSScriptRoot '..\sysmon\overlays\*\*.xml')) {
        @{ Level = $file.Directory.Name; File = "$($file.Directory.Name)\$($file.Name)" }
    }

    # Trigger and Match get one argument: Marker, unique to the test, Level, and
    # ProcessId, the process that ran the trigger. Match gets the Event fields too.
    $saveProgram = {
        param($t)
        $path = Join-Path $env:TEMP "$($t.Marker).exe"
        Copy-Item -LiteralPath "$env:SystemRoot\System32\label.exe" -Destination $path
        Remove-Item -LiteralPath $path
    }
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
            Name    = 'filter driver unload, with its ATT&CK tag'
            EventId = 1
            Fires   = 'low', 'medium', 'high'
            Trigger = { param($t) & "$env:SystemRoot\System32\fltMC.exe" unload $t.Marker | Out-Null }
            Match   = { param($t) $t.Event.CommandLine -like "*$($t.Marker)*" -and $t.Event.RuleName -like '*T1685*' }
        }
        @{
            Name    = 'export of a key under SYSTEM, without the ATT&CK tag of the whole hive'
            EventId = 1
            Fires   = 'low', 'medium', 'high'
            Trigger = { param($t) & "$env:SystemRoot\System32\cmd.exe" /c "reg.exe export HKLM\SYSTEM\$($t.Marker) $env:TEMP\$($t.Marker).reg 2>nul" }
            Match   = {
                param($t)
                $t.Event.Image -like '*\reg.exe' -and $t.Event.CommandLine -like "*$($t.Marker)*" -and
                $t.Event.RuleName -like '*T1012*'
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
            # Sysmon logs this only while "excludes any" means "has none of them", the reverse of Microsoft's page.
            Name    = 'Defender tool attackers use, in the excluded Defender folder: MpCmdRun.exe'
            EventId = 1
            Fires   = 'medium', 'high'
            Trigger = { & "$env:ProgramFiles\Windows Defender\MpCmdRun.exe" -h | Out-Null }
            Match   = { param($t) $t.Event.Image -like '*\Program Files\Windows Defender\MpCmdRun.exe' -and $t.Event.ParentProcessId -eq $t.ProcessId }
        }
        @{
            Name    = 'conhost.exe --headless running a command'
            EventId = 1
            Fires   = 'low', 'medium', 'high'
            Trigger = { & "$env:SystemRoot\System32\conhost.exe" --headless "$env:SystemRoot\System32\cmd.exe" /c exit }
            Match   = {
                param($t)
                $t.Event.Image -like '*\conhost.exe' -and $t.Event.CommandLine -like '*--headless*' -and
                $t.Event.ParentProcessId -eq $t.ProcessId -and $t.Event.RuleName -like '*T1564.003*'
            }
        }
        @{
            Name    = 'group policy read with gpresult.exe'
            EventId = 1
            Fires   = 'low', 'medium', 'high'
            Trigger = { & "$env:SystemRoot\System32\gpresult.exe" /? | Out-Null }
            Match   = { param($t) $t.Event.Image -like '*\gpresult.exe' -and $t.Event.ParentProcessId -eq $t.ProcessId -and $t.Event.RuleName -like '*T1615*' }
        }
        @{
            Name    = 'registry value added with reg.exe'
            EventId = 1
            Fires   = 'low', 'medium', 'high'
            Trigger = {
                param($t)
                & "$env:SystemRoot\System32\reg.exe" add "HKCU\Software\$($t.Marker)" /v a /d b /f | Out-Null
                Remove-Item -LiteralPath "HKCU:\Software\$($t.Marker)"
            }
            Match   = { param($t) $t.Event.CommandLine -like "*$($t.Marker)*" -and $t.Event.RuleName -like '*T1112*' }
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
            Name    = 'file added beside the TLS check'
            EventId = 11
            Fires   = 'low', 'medium', 'high'
            Trigger = {
                param($t)
                $folder = 'C:\Program Files\HyperI\TlsCheck'
                New-Item -ItemType Directory -Path $folder -Force | Out-Null
                $path = Join-Path $folder "$($t.Marker).json"
                Set-Content -LiteralPath $path -Value '{}'
                Remove-Item -LiteralPath $path
            }
            Match   = { param($t) $t.Event.TargetFilename -like "*$($t.Marker).json" }
        }
        @{
            Name    = 'file deleted beside the TLS check'
            EventId = 26
            Fires   = 'medium', 'high'
            Trigger = {
                param($t)
                $folder = 'C:\Program Files\HyperI\TlsCheck'
                New-Item -ItemType Directory -Path $folder -Force | Out-Null
                $path = Join-Path $folder "$($t.Marker).json"
                Set-Content -LiteralPath $path -Value '{}'
                Remove-Item -LiteralPath $path
            }
            Match   = { param($t) $t.Event.TargetFilename -like "*$($t.Marker).json" }
        }
        @{
            Name    = 'saved results of the TLS check changed by an administrator'
            EventId = 13
            Fires   = 'low', 'medium', 'high'
            Trigger = {
                param($t)
                $key = 'HKLM:\SOFTWARE\HyperI\TlsCheck'
                if (-not (Test-Path $key)) { New-Item -Path $key -Force | Out-Null }
                Set-ItemProperty -Path $key -Name $t.Marker -Value 'x'
                Remove-ItemProperty -Path $key -Name $t.Marker
            }
            Match   = { param($t) $t.Event.TargetObject -like "*\HyperI\TlsCheck\$($t.Marker)" }
        }
        @{
            Name    = 'driver file written'
            EventId = 29
            Fires   = 'medium', 'high'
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
            # It meets the first condition of the browser extension rule and none of its others.
            Name    = 'file in a browser folder, without the extension tag'
            EventId = 11
            Fires   = 'low', 'medium', 'high'
            Trigger = {
                param($t)
                $folder = "$env:SystemDrive\$($t.Marker)\Google\Chrome\User Data"
                New-Item -ItemType Directory -Path $folder -Force | Out-Null
                Set-Content -LiteralPath (Join-Path $folder "$($t.Marker).rtf") -Value 'probe'
                Remove-Item -LiteralPath "$env:SystemDrive\$($t.Marker)" -Recurse
            }
            Match   = { param($t) $t.Event.TargetFilename -like "*$($t.Marker).rtf" -and $t.Event.RuleName -notlike '*technique_id=*' }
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
            # Made-up keys whose names end like the real ones, so System Restore and the Run box keep their own.
            Name    = 'System Restore turned off'
            EventId = 13
            Fires   = 'low', 'medium', 'high'
            Trigger = {
                param($t)
                $key = "HKCU:\Software\$($t.Marker)\SystemRestore"
                New-Item -Path $key -Force | Out-Null
                Set-ItemProperty -LiteralPath $key -Name DisableSR -Value 1 -Type DWord
                Remove-Item -LiteralPath "HKCU:\Software\$($t.Marker)" -Recurse
            }
            Match   = { param($t) $t.Event.TargetObject -like "*\$($t.Marker)\SystemRestore\DisableSR" -and $t.Event.RuleName -like '*T1490*' }
        }
        @{
            Name    = 'history of the Run box deleted'
            EventId = 12
            Fires   = 'low', 'medium', 'high'
            Trigger = {
                param($t)
                $key = "HKCU:\Software\$($t.Marker)\Explorer\RunMRU"
                New-Item -Path $key -Force | Out-Null
                Remove-Item -LiteralPath $key
                Remove-Item -LiteralPath "HKCU:\Software\$($t.Marker)" -Recurse
            }
            Match   = {
                param($t)
                $t.Event.TargetObject -like "*\$($t.Marker)\Explorer\RunMRU" -and $t.Event.EventType -eq 'DeleteKey' -and
                $t.Event.RuleName -like '*T1070.003*'
            }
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
            Name    = 'DNS query by curl.exe, which low leaves to the dns-lookups overlay'
            EventId = 22
            Fires   = 'medium', 'high'
            Trigger = {
                param($t)
                & "$env:SystemRoot\System32\curl.exe" -s -o NUL -m 5 "https://$($t.Marker).example.com/"
            }
            Match   = { param($t) $t.Event.QueryName -like "$($t.Marker)*" -and $t.Event.Image -like '*\curl.exe' }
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
            Name    = 'port forward, with its ATT&CK tag and not the one of any service key'
            EventId = 13
            Fires   = 'low', 'medium', 'high'
            Trigger = {
                param($t)
                $key = 'HKLM:\SYSTEM\CurrentControlSet\Services\PortProxy\v4tov4\tcp'
                if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force | Out-Null }
                Set-ItemProperty -LiteralPath $key -Name $t.Marker -Value 'probe'
                Remove-ItemProperty -LiteralPath $key -Name $t.Marker
            }
            Match   = { param($t) $t.Event.TargetObject -like "*\PortProxy\v4tov4\tcp\$($t.Marker)" -and $t.Event.RuleName -like '*T1090.001*' }
        }
        @{
            Name    = 'task scheduler library loaded, with its ATT&CK tag'
            EventId = 7
            Fires   = @('high')
            Trigger = {
                param($t)
                $task = Start-Process -FilePath "$env:SystemRoot\System32\schtasks.exe" -ArgumentList '/query', '/tn', $t.Marker -WindowStyle Hidden -Wait -PassThru
                $t.TaskId = $task.Id
            }
            Match   = {
                param($t)
                $t.Event.ImageLoaded -like '*\taskschd.dll' -and $t.Event.ProcessId -eq $t.TaskId -and ($t.Level -ne 'high' -or $t.Event.RuleName -like '*T1053*')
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
                # PowerShell loads its own library, which high logs, after the runtime. Once that event is here, so is any the exclusion missed.
                foreach ($id in $t.ShellIds | Where-Object { $t.Level -eq 'high' }) {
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
            Name    = 'library with no signature in a temp folder'
            EventId = 7
            Fires   = 'low', 'medium', 'high'
            Trigger = {
                param($t)
                $path = Join-Path $env:TEMP "$($t.Marker).dll"
                # A Windows library with one more byte is in no catalogue. Sysmon logs no event 7 for a .NET one loaded this way.
                [IO.File]::WriteAllBytes($path, [IO.File]::ReadAllBytes("$env:SystemRoot\System32\dpapi.dll") + [byte]0)
                # It loads the file, finds nothing to register and exits.
                Start-Process -FilePath "$env:SystemRoot\System32\regsvr32.exe" -ArgumentList '/s', "`"$path`"" -WindowStyle Hidden -Wait
                Remove-Item -LiteralPath $path
            }
            Match   = { param($t) $t.Event.ImageLoaded -like "*\$($t.Marker).dll" -and $t.Event.RuleName -like '*T1574.001*' }
        }
        @{
            Name    = 'remote support tool, by its file name'
            EventId = 1
            Fires   = 'low', 'medium', 'high'
            Trigger = {
                param($t)
                $path = Join-Path $env:TEMP "$($t.Marker)\AnyDesk.exe"
                New-Item -ItemType Directory -Path (Split-Path -Parent $path) | Out-Null
                Copy-Item -LiteralPath "$env:SystemRoot\System32\label.exe" -Destination $path
                & $path /? | Out-Null
                Remove-Item -LiteralPath (Split-Path -Parent $path) -Recurse
            }
            Match   = { param($t) $t.Event.Image -like "*\$($t.Marker)\AnyDesk.exe" -and $t.Event.RuleName -like '*T1219.002*' }
        }
        @{
            Name    = 'JavaScript file in a temp folder'
            EventId = 11
            Fires   = 'low', 'medium', 'high'
            Trigger = {
                param($t)
                $path = Join-Path $env:TEMP "$($t.Marker).js"
                Set-Content -LiteralPath $path -Value '1'
                Remove-Item -LiteralPath $path
            }
            Match   = { param($t) $t.Event.TargetFilename -like "*$($t.Marker).js" }
        }
        @{
            Name    = 'JavaScript file anywhere else'
            EventId = 11
            Fires   = @('high')
            Trigger = {
                param($t)
                $folder = "$env:SystemDrive\$($t.Marker)"
                New-Item -ItemType Directory -Path $folder | Out-Null
                Set-Content -LiteralPath (Join-Path $folder "$($t.Marker).js") -Value '1'
                Remove-Item -LiteralPath $folder -Recurse
            }
            Match   = { param($t) $t.Event.TargetFilename -like "*$($t.Marker).js" }
        }
        @{
            Name    = 'program saved'
            EventId = 11
            Fires   = 'low', 'medium', 'high'
            Trigger = $saveProgram
            Match   = { param($t) $t.Event.TargetFilename -like "*$($t.Marker).exe" }
        }
        @{
            Name    = 'program saved, a second event with its hash'
            EventId = 29
            Fires   = @('high')
            Trigger = $saveProgram
            Match   = { param($t) $t.Event.TargetFilename -like "*$($t.Marker).exe" -and $t.Event.Hashes -like '*SHA256=*' }
        }
        # High logs pipes with no include rule, so no rule names those events.
        @{
            Name    = 'named pipe with a RemCom name'
            EventId = 17
            Fires   = 'low', 'medium', 'high'
            Trigger = {
                param($t)
                $pipe = New-Object IO.Pipes.NamedPipeServerStream("remcom_$($t.Marker)")
                $pipe.Dispose()
            }
            Match   = { param($t) $t.Event.PipeName -like "*remcom_$($t.Marker)*" -and ($t.Level -eq 'high' -or $t.Event.RuleName -like '*technique_id=T*') }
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
            Match   = { param($t) $t.Event.PipeName -like "*msagent_$($t.Marker)*" -and ($t.Level -eq 'high' -or $t.Event.RuleName -like '*technique_id=T*') }
        }
    )
}

BeforeAll {
    $script:Sysmon = Join-Path $PSScriptRoot '..\sysmon'
    $script:Installer = Join-Path $script:Sysmon 'Install-HyperiSysmon.ps1'
    $script:Program = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'Sysmon64a' } else { 'Sysmon64' }
    $script:Log = 'Microsoft-Windows-Sysmon/Operational'

    function New-NewerConfig {
        # A level's config with a schema no Sysmon has yet.
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Writes a test file.')]
        param([string]$From, [string]$To)
        (Get-Content -LiteralPath $From -Raw) -replace 'schemaversion="[\d.]+"', 'schemaversion="99.0"' | Set-Content -LiteralPath $To
    }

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

    function Get-LoadedText {
        # The rules Sysmon has loaded, whose text is UTF-16.
        $rules = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\SysmonDrv\Parameters').Rules
        return [Text.Encoding]::GetEncoding(28591).GetString([byte[]]$rules) -replace "`0"
    }

    function Install-Sysmon {
        # sysmon -c returns before the service applies the rules, which it logs as event 16.
        param([hashtable]$Arguments)
        $since = (Get-Date).AddSeconds(-1)
        $result = & $script:Installer @Arguments -AcceptEula
        if ($result.Action -notin 'Unchanged', 'Recorded') {
            $clock = [Diagnostics.Stopwatch]::StartNew()
            $match = { param($t) "$($t.Event.ConfigurationFileHash)" -match $t.Hash }
            $applied = Get-SysmonEvent -Id 16 -Since $since -Match $match -Test @{ Hash = $result.ConfigHash } -WaitSeconds 30
            if (-not $applied) { throw "Sysmon logged no event 16 for config $($result.ConfigHash) in 30 s" }
            Write-Information -InformationAction Continue "Sysmon event 16 for $($result.ConfigHash.Substring(0, 12)): after $($clock.ElapsedMilliseconds) ms"
            # For a few seconds after a load Sysmon can run without its rules. Every level names a whoami start.
            Start-Sleep -Seconds 1
            $named = { param($t) [int]$t.Event.ProcessId -eq $t.Started -and $t.Event.RuleName -match 'rule=' }
            do {
                $asked = (Get-Date).AddSeconds(-1)
                $whoami = Start-Process -FilePath "$env:SystemRoot\System32\whoami.exe" -WindowStyle Hidden -PassThru
                $running = Get-SysmonEvent -Id 1 -Since $asked -Match $named -Test @{ Started = $whoami.Id } -WaitSeconds 3
            } until ($running -or $clock.Elapsed.TotalSeconds -gt 60)
            if (-not $running) { throw "Sysmon ran without its rules for 60 s after it loaded $($result.ConfigHash)" }
        }
        return $result
    }
}

Describe 'Install-HyperiSysmon' {
    It 'stops without -AcceptEula' {
        { & $script:Installer -Profiles low } |
            Should -Throw '*-AcceptEula*'
    }

    It 'previews under -WhatIf, changes nothing and leaves no staging folder' {
        $record = 'HKLM:\SOFTWARE\HyperI\Sysmon'
        $recorded = "$(Get-ItemProperty -LiteralPath $record -ErrorAction SilentlyContinue)"
        $temp = Join-Path $env:SystemRoot 'Temp'
        $before = @(Get-ChildItem -LiteralPath $temp -Filter 'hyperi-sysmon-*' -Directory).Count
        $service = [bool](Get-CimInstance -ClassName Win32_Service -Filter "Name='$script:Program'")
        $result = & $script:Installer -Profiles low, directory -AttackLabels true -AcceptEula -WhatIf
        $result.Action | Should -Be 'Unchanged'
        "$(Get-ItemProperty -LiteralPath $record -ErrorAction SilentlyContinue)" | Should -Be $recorded
        @(Get-ChildItem -LiteralPath $temp -Filter 'hyperi-sysmon-*' -Directory).Count | Should -Be $before
        [bool](Get-CimInstance -ClassName Win32_Service -Filter "Name='$script:Program'") | Should -Be $service
    }
}

Describe 'level <_>' -ForEach $Levels {
    BeforeAll {
        $script:Level = $_
        $script:Config = Join-Path $script:Sysmon "hyperi-sysmon-$_.xml"
        $script:Applied = Install-Sysmon @{ Profiles = $_; AttackLabels = 'true' }
    }

    It 'loads the config' {
        $script:Applied.Action | Should -BeIn 'Installed', 'ConfigUpdated'
        $script:Applied.ConfigHash | Should -Be (Get-FileHash -LiteralPath $script:Config -Algorithm SHA256).Hash
    }

    It 'changes nothing on a second run' {
        $again = & $script:Installer -Profiles $script:Level -AttackLabels true -AcceptEula
        $again.Action | Should -Be 'Unchanged'
        $again.AttackLabels | Should -Be 'true'
        $again.Profiles | Should -Be $script:Level
    }

    It 'lets Event Log Readers read the Sysmon channel, so WEF can forward it' {
        # WEF reads as NETWORK SERVICE, which the client GPO adds to Event Log Readers (ER, S-1-5-32-573).
        $access = (& wevtutil.exe gl Microsoft-Windows-Sysmon/Operational | Select-String 'channelAccess:').ToString()
        $access | Should -Match '\(A;[^;]*;0x[0-9a-f]*[13579bdf];[^;]*;[^;]*;(ER|S-1-5-32-573)\)'
    }

    It '<Name>' -ForEach $Detections {
        $test = @{ Marker = 'hp' + [guid]::NewGuid().ToString('N').Substring(0, 12); ProcessId = $PID; Level = $script:Level }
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

Describe 'the hourly TLS check' {
    BeforeAll {
        $script:TlsInstaller = Join-Path $PSScriptRoot '..\tls\Install-HyperiTlsCheck.ps1'
        $script:Key = 'HKLM:\SOFTWARE\HyperI\TlsCheck'
        Install-Sysmon @{ Profiles = 'high' } | Out-Null
        & $script:TlsInstaller | Out-Null
    }

    AfterAll { & $script:TlsInstaller -Uninstall -Purge | Out-Null }

    It 'saves its results unlogged, and an administrator changes them logged' {
        $marker = 'hp' + [guid]::NewGuid().ToString('N').Substring(0, 12)
        $before = (Get-ItemProperty $script:Key).boot
        $scheduler = New-Object -ComObject Schedule.Service
        $scheduler.Connect()
        # The installer's own writes come before this, so they can't match.
        Start-Sleep -Seconds 2
        $since = Get-Date
        [void]$scheduler.GetFolder('\HyperI').GetTask('TlsCheck').Run($null)
        $deadline = (Get-Date).AddSeconds(60)
        while ((Get-ItemProperty $script:Key).boot -eq $before -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
        (Get-ItemProperty $script:Key).boot | Should -Not -Be $before
        Set-ItemProperty -Path $script:Key -Name $marker -Value 'x'
        Remove-ItemProperty -Path $script:Key -Name $marker
        # The administrator's write comes last, so once it is in the log the check's would be too.
        Get-SysmonEvent -Id 13 -Since $since -Match { param($t) $t.Event.TargetObject -like "*\TlsCheck\$($t.Marker)" } -Test @{ Marker = $marker } -WaitSeconds 20 | Should -Not -BeNullOrEmpty
        Get-SysmonEvent -Id 13 -Since $since -Match { param($t) $t.Event.TargetObject -like '*\TlsCheck\boot' } -Test @{} -WaitSeconds 1 | Should -BeNullOrEmpty
    }
}

Describe 'dns-lookups overlay at low' {
    BeforeAll { $script:Applied = Install-Sysmon @{ Profiles = 'low', 'dns-lookups'; AttackLabels = 'true' } }

    It 'logs a lookup by curl.exe, which low alone skips' {
        $script:Applied.Profiles | Should -Be 'low', 'dns-lookups'
        $marker = 'hp' + [guid]::NewGuid().ToString('N').Substring(0, 12)
        $since = (Get-Date).AddSeconds(-1)
        & "$env:SystemRoot\System32\curl.exe" -s -o NUL -m 5 "https://$marker.example.com/"
        $match = { param($t) $t.Event.QueryName -like "$($t.Marker)*" -and $t.Event.Image -like '*\curl.exe' }
        Get-SysmonEvent -Id 22 -Since $since -Match $match -Test @{ Marker = $marker } -WaitSeconds 20 | Should -Not -BeNullOrEmpty
    }
}

Describe 'connections overlay at low' {
    BeforeAll { $script:Applied = Install-Sysmon @{ Profiles = 'low', 'connections'; AttackLabels = 'true' } }

    It 'logs a connection by curl.exe, which low alone skips' {
        $script:Applied.Profiles | Should -Be 'low', 'connections'
        $since = (Get-Date).AddSeconds(-1)
        $curl = Start-Process -FilePath "$env:SystemRoot\System32\curl.exe" -ArgumentList '-s', '-o', 'NUL', '-m', '10', 'https://1.1.1.1/' -NoNewWindow -Wait -PassThru
        if ($curl.ExitCode -in 7, 28) { throw "no TCP connection to 1.1.1.1:443 (curl exit $($curl.ExitCode))" }
        $match = { param($t) $t.Event.DestinationIp -eq '1.1.1.1' -and $t.Event.ProcessId -eq $t.CurlId }
        Get-SysmonEvent -Id 3 -Since $since -Match $match -Test @{ CurlId = $curl.Id } -WaitSeconds 20 | Should -Not -BeNullOrEmpty
    }
}

Describe 'developer overlay at <_>' -ForEach 'low', 'medium' {
    BeforeAll {
        $script:Applied = Install-Sysmon @{ Profiles = $_, 'developer'; AttackLabels = 'true' }
        # A copy of cmd.exe under Node's name stands in for it.
        $script:Folder = Join-Path $env:SystemDrive ('hp' + [guid]::NewGuid().ToString('N').Substring(0, 12))
        New-Item -ItemType Directory -Path (Join-Path $script:Folder '.vscode') | Out-Null
        Copy-Item -LiteralPath "$env:SystemRoot\System32\cmd.exe" -Destination (Join-Path $script:Folder 'node.exe')
    }

    AfterAll { Remove-Item -LiteralPath $script:Folder -Recurse -Force }

    It 'logs what node.exe starts, under its technique where a rule has one' {
        $since = (Get-Date).AddSeconds(-1)
        & (Join-Path $script:Folder 'node.exe') /c "$env:SystemRoot\System32\label.exe /? & $env:SystemRoot\System32\whoami.exe" | Out-Null
        $match = { param($t) $t.Event.Image -like "*\$($t.Name)" -and $t.Event.ParentImage -like "$($t.Folder)\*" }
        (Get-SysmonEvent -Id 1 -Since $since -Match $match -Test @{ Name = 'label.exe'; Folder = $script:Folder } -WaitSeconds 20).RuleName | Should -Be 'rule=developer_starts'
        (Get-SysmonEvent -Id 1 -Since $since -Match $match -Test @{ Name = 'whoami.exe'; Folder = $script:Folder } -WaitSeconds 20).RuleName | Should -BeLike '*T1033*'
    }

    It 'logs an editor task written' {
        $since = (Get-Date).AddSeconds(-1)
        Set-Content -LiteralPath (Join-Path $script:Folder '.vscode\tasks.json') -Value '{}'
        $match = { param($t) $t.Event.TargetFilename -eq "$($t.Folder)\.vscode\tasks.json" }
        Get-SysmonEvent -Id 11 -Since $since -Match $match -Test @{ Folder = $script:Folder } -WaitSeconds 20 | Should -Not -BeNullOrEmpty
    }
}

Describe 'directory overlay at low' {
    BeforeAll {
        $script:OverlayApplied = Install-Sysmon @{ Profiles = 'low', 'ad-ds'; AttackLabels = 'true' }
    }

    It 'loads the composed config' {
        $script:OverlayApplied.Profiles | Should -Be 'low', 'directory'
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
    @{ Name = 'web'; Parent = 'w3wp.exe'; Technique = 'T1505.003' }
    @{ Name = 'database'; Parent = 'sqlservr.exe'; Technique = 'T1505.001' }
) {
    BeforeAll {
        $script:OverlayApplied = Install-Sysmon @{ Profiles = "low,$Name"; AttackLabels = 'true' }
        # A copy of cmd.exe under the server's image name stands in for the server.
        $script:Folder = Join-Path $env:SystemDrive ('hp' + [guid]::NewGuid().ToString('N').Substring(0, 12))
        New-Item -ItemType Directory -Path $script:Folder | Out-Null
        $script:Server = Join-Path $script:Folder $Parent
        Copy-Item -LiteralPath "$env:SystemRoot\System32\cmd.exe" -Destination $script:Server
    }

    AfterAll { Remove-Item -LiteralPath $script:Folder -Recurse -Force }

    It 'loads the composed config' {
        $script:OverlayApplied.Profiles | Should -Be 'low', $Name
        $script:OverlayApplied.Action | Should -BeIn 'Installed', 'ConfigUpdated'
    }

    It 'logs a process <Parent> starts, which low alone skips' {
        $since = (Get-Date).AddSeconds(-1)
        & $script:Server /c "$env:SystemRoot\System32\label.exe /?" | Out-Null
        $match = { param($t) $t.Event.Image -like '*\label.exe' -and $t.Event.ParentImage -eq $t.Server }
        Get-SysmonEvent -Id 1 -Since $since -Match $match -Test @{ Server = $script:Server } -WaitSeconds 20 | Should -Not -BeNullOrEmpty
    }

    It 'tags a process <Parent> starts with its own technique, not that of a rule on the process' {
        $since = (Get-Date).AddSeconds(-1)
        & $script:Server /c "$env:SystemRoot\System32\whoami.exe" | Out-Null
        $match = { param($t) $t.Event.Image -like '*\whoami.exe' -and $t.Event.ParentImage -eq $t.Server }
        $found = Get-SysmonEvent -Id 1 -Since $since -Match $match -Test @{ Server = $script:Server } -WaitSeconds 20
        $found.RuleName | Should -BeLike "technique_id=$Technique,*"
    }

    It 'logs an executable <Parent> writes, with its technique' {
        $target = Join-Path $script:Folder ('hp' + [guid]::NewGuid().ToString('N').Substring(0, 12) + '.exe')
        $since = (Get-Date).AddSeconds(-1)
        $copied = & $script:Server /c copy /y "$env:SystemRoot\System32\label.exe" $target
        $match = { param($t) $t.Event.TargetFilename -eq $t.Target -and $t.Event.Image -eq $t.Server -and $t.Event.RuleName -like "*$($t.Technique)*" }
        $found = Get-SysmonEvent -Id 11 -Since $since -Match $match -Test @{ Target = $target; Server = $script:Server; Technique = $Technique } -WaitSeconds 20
        # 255 is Sysmon's own error report. wevtutil reads in its own process, so this one holds no part of Sysmon.
        $logged = if (-not $found) { @(& wevtutil.exe qe $script:Log '/q:*[System[(EventID=11 or EventID=29 or EventID=255) and TimeCreated[timediff(@SystemTime) <= 60000]]]' /f:xml) -join "`n" }
        $found | Should -Not -BeNullOrEmpty -Because "copy said $copied, the file is there: $(Test-Path -LiteralPath $target), and Sysmon logged:`n$logged"
    }
}

Describe 'Install-HyperiSysmon repairs a Rules value edited in the registry' {
    BeforeAll {
        $script:Parameters = 'HKLM:\SYSTEM\CurrentControlSet\Services\SysmonDrv\Parameters'
        $script:High = Join-Path $script:Sysmon 'hyperi-sysmon-high.xml'
        & $script:Installer -Profiles low -AttackLabels true -AcceptEula | Out-Null
        $script:LowRules = (Get-ItemProperty -LiteralPath $script:Parameters -Name Rules).Rules
        & $script:Installer -Profiles high -AttackLabels true -AcceptEula | Out-Null
        $script:HighRules = (Get-ItemProperty -LiteralPath $script:Parameters -Name Rules).Rules
        Set-ItemProperty -LiteralPath $script:Parameters -Name Rules -Value ([byte[]]$script:LowRules) -Type Binary
    }

    It 'leaves ConfigHash unchanged when Rules is edited' {
        (Get-ItemProperty -LiteralPath $script:Parameters -Name ConfigHash).ConfigHash |
            Should -Be ('SHA256=' + (Get-FileHash -LiteralPath $script:High -Algorithm SHA256).Hash)
    }

    It 'reloads the config on the next run' {
        (& $script:Installer -Profiles high -AttackLabels true -AcceptEula).Action | Should -Be 'ConfigUpdated'
        $now = [byte[]](Get-ItemProperty -LiteralPath $script:Parameters -Name Rules).Rules
        [Convert]::ToBase64String($now) | Should -Be ([Convert]::ToBase64String([byte[]]$script:HighRules))
    }

    It 'reloads it where the edit left no rules' {
        Set-ItemProperty -LiteralPath $script:Parameters -Name Rules -Value ([byte[]](0..63)) -Type Binary
        $repaired = & $script:Installer -Profiles high -AttackLabels true -AcceptEula
        $repaired.Action | Should -Be 'ConfigUpdated'
        $repaired.ConfigHash | Should -Be (Get-FileHash -LiteralPath $script:High -Algorithm SHA256).Hash
    }
}

Describe 'Install-HyperiSysmon records what it loaded' {
    It 'writes ConfigFileHash, Profiles and AttackLabels for deployment tools' {
        & $script:Installer -Profiles low, web, dns-lookups, mssql -AttackLabels true -AcceptEula | Out-Null
        $state = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\HyperI\Sysmon'
        $state.ConfigFileHash | Should -Be (Get-FileHash -LiteralPath (Join-Path $script:Sysmon 'hyperi-sysmon-low.xml') -Algorithm SHA256).Hash
        $state.Profiles | Should -Be 'low,database,dns-lookups,web'
        $files = 'database', 'dns-lookups', 'web' | ForEach-Object { Join-Path $script:Sysmon "overlays\low\hyperi-overlay-$_.xml" }
        $state.OverlayFileHash | Should -Be ((Get-FileHash -LiteralPath $files -Algorithm SHA256).Hash -join ',')
        $state.AttackLabels | Should -Be 'true'
    }

    It 'loads the same config from <List>' -ForEach @(
        # Two of them add rules to the same events. -WhatIf would return Unchanged either way.
        @{ List = 'another order'; Asked = @{ Profiles = 'mssql', 'dns-lookups', 'web', 'low' } }
        @{ List = 'one text, as powershell -File passes it'; Asked = @{ Profiles = 'Web, low,dns-lookups,database' } }
        @{ List = 'a longer list with the rest left out'; Asked = @{ Profiles = 'low', 'iis', 'dns-lookups', 'mssql', 'developer'; LeaveOut = 'developer' } }
        @{ List = 'a list with one service of an overlay left out and another kept'; Asked = @{ Profiles = 'low', 'iis', 'apache', 'dns-lookups', 'mssql'; LeaveOut = 'apache' } }
    ) {
        (& $script:Installer @Asked -AttackLabels true -AcceptEula).Action | Should -Be 'Unchanged'
    }

    It 'leaves the record alone under -WhatIf' {
        $record = 'HKLM:\SOFTWARE\HyperI\Sysmon'
        Set-ItemProperty -LiteralPath $record -Name ConfigFileHash -Value 'edited'
        (& $script:Installer -Profiles low, web, dns-lookups, mssql -AttackLabels true -AcceptEula -WhatIf).Action | Should -Be 'Unchanged'
        (Get-ItemProperty -LiteralPath $record).ConfigFileHash | Should -Be 'edited'
    }

    It 'says so when the record was all it put right' {
        $asked = @{ Profiles = 'low', 'web', 'dns-lookups', 'mssql'; AttackLabels = 'true' }
        (& $script:Installer @asked -AcceptEula).Action | Should -Be 'Recorded'
        (& $script:Installer @asked -AcceptEula).Action | Should -Be 'Unchanged'
    }

    It 'stops at <What>' -ForEach @(
        @{ What = 'a name that is no profile'; Asked = @{ Profiles = 'webserver' }; Said = 'webserver is no profile*' }
        @{ What = 'a level left out'; Asked = @{ LeaveOut = 'medium' }; Said = '-LeaveOut takes no level*' }
        @{ What = 'an empty path'; Asked = @{ ConfigPath = '' }; Said = '*ConfigPath*' }
    ) {
        { & $script:Installer @Asked -AcceptEula } | Should -Throw $Said
    }

    It 'gives medium with no level named, and says which profile has no Sysmon rules' {
        $said = $null
        $result = & $script:Installer -Profiles tls-check -AcceptEula -WhatIf -WarningVariable said -WarningAction SilentlyContinue
        $result.Profiles | Should -Be 'medium'
        "$said" | Should -Be 'tls-check has no Sysmon rules, so it is skipped.'
    }
}

Describe 'Install-HyperiSysmon -AttackLabels false' {
    BeforeAll {
        $script:Low = Join-Path $script:Sysmon 'hyperi-sysmon-low.xml'
        $script:Off = Install-Sysmon @{ Profiles = 'low', 'dns-lookups', 'web' }
    }

    It 'takes the overlays without labels too' {
        $names = Get-LoadedText
        $names | Should -Match 'rule=include_'
        $names | Should -Not -Match 'technique_id='
        $marker = 'hp' + [guid]::NewGuid().ToString('N').Substring(0, 12)
        $since = (Get-Date).AddSeconds(-1)
        # Low alone skips a lookup by curl.exe.
        & "$env:SystemRoot\System32\curl.exe" -s -o NUL -m 5 "https://$marker.example.com/"
        $match = { param($t) $t.Event.QueryName -like "$($t.Marker)*" -and $t.Event.Image -like '*\curl.exe' }
        Get-SysmonEvent -Id 22 -Since $since -Match $match -Test @{ Marker = $marker } -WaitSeconds 20 | Should -Not -BeNullOrEmpty
    }

    It 'loads the config without labels and records the file it was given' {
        $script:Off.Action | Should -BeIn 'Installed', 'ConfigUpdated'
        $script:Off.AttackLabels | Should -Be 'false'
        $state = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\HyperI\Sysmon'
        $state.AttackLabels | Should -Be 'false'
        $state.ConfigFileHash | Should -Be (Get-FileHash -LiteralPath $script:Low -Algorithm SHA256).Hash
    }

    It 'names whoami after its rule, with no technique' {
        $since = (Get-Date).AddSeconds(-1)
        & "$env:SystemRoot\System32\whoami.exe" | Out-Null
        $match = { param($t) $t.Event.Image -like '*\whoami.exe' -and $t.Event.ParentProcessId -eq $t.ProcessId }
        $found = Get-SysmonEvent -Id 1 -Since $since -Match $match -Test @{ ProcessId = $PID } -WaitSeconds 20
        $found.RuleName | Should -BeLike 'rule=include_*'
        $found.RuleName | Should -Not -BeLike '*technique*'
    }

    It 'takes the technique off the names of an edited config, and changes nothing on a second run' {
        $own = Join-Path $TestDrive 'own.xml'
        (Get-Content -LiteralPath $script:Low -Raw).Replace('>whoami.exe<', '>whoami2.exe<') | Set-Content -LiteralPath $own -NoNewline
        (& $script:Installer -ConfigPath $own -Profiles low, web -AcceptEula).Action | Should -Be 'ConfigUpdated'
        $loaded = Get-LoadedText
        $loaded | Should -Match 'whoami2\.exe'
        $loaded | Should -Not -Match 'technique_id='
        $again = & $script:Installer -ConfigPath $own -Profiles low, web -AcceptEula
        $again.Action | Should -Be 'Unchanged'
        $again.Profiles | Should -Be 'custom', 'web'
    }

    It 'takes a technique written with spaces off, and a name that is a technique alone' {
        $own = Join-Path $TestDrive 'spaced.xml'
        $name = 'name="technique_id=T1033,technique_name=System Owner/User Discovery,rule=include_living_off_the_land">whoami.exe<'
        $text = Get-Content -LiteralPath $script:Low -Raw
        $text | Should -Match ([regex]::Escape($name))
        $text = $text.Replace($name, 'name="rule=site_watch, technique_id=T1033, technique_name=System Owner/User Discovery">whoami.exe<')
        ([regex]'(name="technique_id=[^"]*?),rule=[^"]*"').Replace($text, '$1"', 1) | Set-Content -LiteralPath $own -NoNewline
        (& $script:Installer -ConfigPath $own -Profiles low -AcceptEula).Action | Should -Be 'ConfigUpdated'
        $loaded = Get-LoadedText
        $loaded | Should -Match 'rule=site_watch'
        $loaded | Should -Not -Match 'technique_'
    }

    It 'loads a config with no technique as it is, with the installer in a folder by itself' {
        $own = Join-Path $TestDrive 'no-technique.xml'
        $text = (Get-Content -LiteralPath $script:Low -Raw) -replace 'technique_id=[^"]*?,rule=', 'rule=' -replace '\r?\n', "`r`n"
        ([xml]$text).SelectNodes("//*[contains(@name, 'technique_')]").Count | Should -Be 0
        [IO.File]::WriteAllText($own, $text)
        $alone = Join-Path $TestDrive 'Install-HyperiSysmon.ps1'
        Copy-Item -LiteralPath $script:Installer -Destination $alone
        $result = & $alone -ConfigPath $own -AcceptEula
        $result.ConfigHash | Should -Be (Get-FileHash -LiteralPath $own -Algorithm SHA256).Hash
    }

    It 'leaves the record alone where a config fails to load' {
        $newer = Join-Path $TestDrive 'newer.xml'
        New-NewerConfig -From $script:Low -To $newer
        $before = "$(Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\HyperI\Sysmon')"
        { & $script:Installer -ConfigPath $newer -AttackLabels true -AcceptEula } | Should -Throw
        "$(Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\HyperI\Sysmon')" | Should -Be $before
    }

    It 'reads a read-only config' {
        $given = Join-Path $TestDrive 'read-only.xml'
        Copy-Item -LiteralPath $script:Low -Destination $given
        [IO.File]::SetAttributes($given, [IO.FileAttributes]::ReadOnly)
        try { (& $script:Installer -ConfigPath $given -Profiles low, database -AcceptEula).Action | Should -Be 'ConfigUpdated' }
        finally { [IO.File]::SetAttributes($given, [IO.FileAttributes]::Normal) }
    }

    It 'turns back on' {
        $result = & $script:Installer -Profiles low -AttackLabels true -AcceptEula
        $result.AttackLabels | Should -Be 'true'
        $result.ConfigHash | Should -Be (Get-FileHash -LiteralPath $script:Low -Algorithm SHA256).Hash
    }
}

Describe 'Install-HyperiSysmon when a step fails' {
    BeforeAll {
        # Its functions and the values they read, without running it.
        $ast = [Management.Automation.Language.Parser]::ParseFile($script:Installer, [ref]$null, [ref]$null)
        $wanted = '$RestartFirst', '$DriverParameters', '$MicrosoftRoots', '$StateKey'
        foreach ($statement in $ast.EndBlock.Statements) {
            $isFunction = $statement -is [Management.Automation.Language.FunctionDefinitionAst]
            if ($isFunction -or ($statement -is [Management.Automation.Language.AssignmentStatementAst] -and $wanted -contains $statement.Left.Extent.Text)) {
                . ([scriptblock]::Create($statement.Extent.Text))
            }
        }
        Set-StrictMode -Version 3.0
        $ErrorActionPreference = 'Stop'
        $script:Work = Join-Path $env:SystemRoot ('Temp\hp' + [guid]::NewGuid().ToString('N').Substring(0, 12))
        New-Item -ItemType Directory -Path $script:Work | Out-Null
        $script:Low = Join-Path $script:Sysmon 'hyperi-sysmon-low.xml'
        $script:High = Join-Path $script:Sysmon 'hyperi-sysmon-high.xml'
        $script:Broken = Join-Path $script:Work 'broken.cmd'
        Set-Content -LiteralPath $script:Broken -Value '@>>"%~dpn0.log" echo %*', '@echo the driver is blocked', '@exit /b 5'
        & $script:Installer -Profiles low -AcceptEula | Out-Null
        $script:Before = Get-InstalledSysmon
    }

    AfterAll {
        Remove-Item -LiteralPath $script:Work -Recurse -Force
        & $script:Installer -Profiles low -AcceptEula | Out-Null
    }

    It 'puts every rule of <File> on the level' -ForEach $Overlays {
        $config = Join-Path $script:Work 'composed.xml'
        Copy-Item -LiteralPath (Join-Path $script:Sysmon "hyperi-sysmon-$Level.xml") -Destination $config
        $before = [xml](Get-Content -LiteralPath $config -Raw)
        $path = Join-Path $script:Sysmon "overlays\$File"
        Add-Overlay -ConfigFile $config -OverlayFile $path
        $after = [xml](Get-Content -LiteralPath $config -Raw)
        foreach ($filter in ([xml](Get-Content -LiteralPath $path -Raw)).SelectNodes('/Sysmon/EventFiltering/RuleGroup/*')) {
            $place = "//$($filter.LocalName)[@onmatch='$($filter.GetAttribute('onmatch'))']"
            if ($filter.GetAttribute('onmatch') -eq 'include' -and -not $before.SelectSingleNode($place)) {
                $after.SelectSingleNode($place) | Should -BeNullOrEmpty -Because "$($filter.LocalName) is logged in full"
                continue
            }
            $after.SelectSingleNode($place) | Should -Not -BeNullOrEmpty
            $there = @($after.SelectNodes("$place/*") | ForEach-Object { $_.OuterXml })
            foreach ($rule in $filter.SelectNodes('*')) { $there | Should -Contain $rule.OuterXml }
        }
    }

    It 'keeps the other event of a group that has two' {
        $config = Join-Path $script:Work 'two.xml'
        '<Sysmon schemaversion="4.50"><EventFiltering><RuleGroup groupRelation="or"><RawAccessRead onmatch="include"/><DriverLoad onmatch="exclude"/></RuleGroup></EventFiltering></Sysmon>' | Set-Content -LiteralPath $config
        Add-Overlay -ConfigFile $config -OverlayFile (Join-Path $script:Sysmon 'overlays\low\hyperi-overlay-directory.xml')
        $after = [xml](Get-Content -LiteralPath $config -Raw)
        $after.SelectSingleNode('//DriverLoad') | Should -Not -BeNullOrEmpty
        @($after.SelectNodes('//RawAccessRead')).ForEach({ $_.GetAttribute('onmatch') }) | Should -Be 'exclude'
    }

    It 'reads the built-in Sysmon by a path a 32-bit PowerShell can open' {
        $script:Reachable = Join-Path $script:Work 'sysmon.exe'
        Copy-Item -LiteralPath $script:Before.Path -Destination $script:Reachable
        Mock Get-BuiltInSysmonPath { $script:Reachable }
        Mock Get-CimInstance { [pscustomobject]@{ PathName = "$env:windir\System32\sysmon.exe" } } -ParameterFilter { $Filter -like "*'$($script:Before.Name)'*" }
        $found = Get-InstalledSysmon
        $found.BuiltIn | Should -BeTrue
        $found.Path | Should -Be $script:Reachable
        $found.Version | Should -Be $script:Before.Version
    }

    It 'puts the old Sysmon back when the new one does not install' {
        { Switch-Sysmon -Installed $script:Before.Path -Source $script:Broken -Config $script:High -Staging $script:Work } |
            Should -Throw "*$($script:Before.Version) is back, running this config*the driver is blocked*"
        (Get-Service -Name $script:Before.Name).Status | Should -Be 'Running'
        (Get-InstalledSysmon).Version | Should -Be $script:Before.Version
        Get-LoadedConfigHash | Should -Be (Get-FileHash -LiteralPath $script:High -Algorithm SHA256).Hash
        $calls = @(Get-Content -LiteralPath (Join-Path $script:Work 'broken.log'))
        $calls.Count | Should -Be 2
        $calls[0] | Should -BeLike '-accepteula -i *hyperi-sysmon-high.xml*'
        $calls[1] | Should -BeLike '-accepteula -u force*'
    }

    It 'gives a Sysmon that does not uninstall its rules again' {
        $since = Get-Date
        $rules = Get-RulesHash
        $script:Cleared = ''
        Mock Invoke-Sysmon { $script:Cleared = Get-RulesHash; throw 'the service is busy' } -ParameterFilter { $Arguments -contains '-u' }
        { Switch-Sysmon -Installed $script:Before.Path -Source $script:Broken -Config $script:High -Staging $script:Work } | Should -Throw '*the service is busy*'
        (Get-Service -Name $script:Before.Name).Status | Should -Be 'Running'
        Get-LoadedConfigHash | Should -Be (Get-FileHash -LiteralPath $script:High -Algorithm SHA256).Hash
        $script:Cleared | Should -Not -Be $rules
        Get-RulesHash | Should -Be $rules
        # Sysmon logs each change of its rules a moment later.
        $last = (Get-Date).AddSeconds(30)
        do {
            Start-Sleep -Seconds 1
            $changes = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 16; StartTime = $since } -ErrorAction SilentlyContinue).Count
        } until ($changes -ge 2 -or (Get-Date) -gt $last)
        $changes | Should -Be 2
    }

    It 'says so when a Sysmon that does not uninstall rejects the new config' {
        $newer = Join-Path $script:Work 'rejected.xml'
        New-NewerConfig -From $script:Low -To $newer
        Mock Invoke-Sysmon { throw 'the service is busy' } -ParameterFilter { $Arguments -contains '-u' }
        { Switch-Sysmon -Installed $script:Before.Path -Source $script:Broken -Config $newer -Staging $script:Work } |
            Should -Throw '*the service is busy*has no rules until an install works*'
    }

    It 'puts it back with its default config when it can not read the new one' {
        $newer = Join-Path $script:Work 'newer.xml'
        New-NewerConfig -From $script:Low -To $newer
        { Switch-Sysmon -Installed $script:Before.Path -Source $script:Broken -Config $newer -Staging $script:Work } |
            Should -Throw "*$($script:Before.Version) is back, running Sysmon's default config*"
        (Get-Service -Name $script:Before.Name).Status | Should -Be 'Running'
    }

    It '<Case>' -ForEach @(
        @{ Case = 'deletes the key of a service Sysmon can not delete, after four tries'; Lines = '@echo DeleteService failed', '@exit /b 1'; Tries = 4; Message = 'Restart it, then run this again*DeleteService failed'; KeyLeft = $false }
        @{ Case = 'leaves the key where an uninstall fails for another reason'; Lines = '@echo the disk is full', '@exit /b 1'; Tries = 1; Message = 'exited 1*the disk is full'; KeyLeft = $true }
        @{ Case = 'tries again while another process holds the file'; Lines = '@if exist "%~dpn0.once" exit /b 0', '@copy nul "%~dpn0.once" >nul', '@echo failed to copy (os error 32)', '@exit /b 1'; Tries = 2; Message = ''; KeyLeft = $true }
        @{ Case = 'says what to close when it stays held'; Lines = '@echo failed to copy (os error 32)', '@exit /b 1'; Tries = 10; Message = 'because a process holds it'; KeyLeft = $true }
        @{ Case = 'leaves the key while the service still runs'; Lines = '@echo DeleteService failed', '@exit /b 1'; Tries = 4; Message = 'exited 1*DeleteService failed'; KeyLeft = $true; Running = $true }
        @{ Case = 'leaves the key where a later try works'; Lines = '@if exist "%~dpn0.once" exit /b 0', '@copy nul "%~dpn0.once" >nul', '@echo DeleteService failed', '@exit /b 1'; Tries = 2; Message = ''; KeyLeft = $true }
    ) {
        Mock Start-Sleep { }
        $name = 'Hyperi' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $program = Join-Path $script:Work "$name.cmd"
        Set-Content -LiteralPath $program -Value (@('@>>"%~dpn0.log" echo %*') + $Lines)
        $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$name"
        New-Item -Path "$key\Security" -Force | Out-Null
        $process = $null
        if ($_.ContainsKey('Running')) {
            Copy-Item -LiteralPath "$env:SystemRoot\System32\ping.exe" -Destination (Join-Path $script:Work "$name.exe")
            $process = Start-Process -FilePath (Join-Path $script:Work "$name.exe") -ArgumentList '-n', '120', '127.0.0.1' -WindowStyle Hidden -PassThru
        }
        try {
            $run = { Invoke-Sysmon -Path $program -Arguments '-accepteula', '-u' }
            if ($Message) { $run | Should -Throw "*$Message*" } else { $run | Should -Not -Throw }
            @(Get-Content -LiteralPath (Join-Path $script:Work "$name.log")).Count | Should -Be $Tries
            Test-Path -LiteralPath $key | Should -Be $KeyLeft
        }
        finally {
            if ($process) { $process.Kill(); [void]$process.WaitForExit(10000) }
            Remove-Item -LiteralPath $key -Recurse -ErrorAction SilentlyContinue
        }
    }

    It 'changes nothing while another program holds its file' {
        $record = 'HKLM:\SOFTWARE\HyperI\Sysmon'
        New-Item -Path $record -Force | Out-Null
        $handle = [IO.File]::Open($script:Before.Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        try { { Switch-Sysmon -Installed $script:Before.Path -Source $script:Broken -Config $script:Low -Staging $script:Work } | Should -Throw '*left as it was*' }
        finally { $handle.Dispose() }
        (Get-Service -Name $script:Before.Name).Status | Should -Be 'Running'
        Test-Path -LiteralPath $record | Should -BeTrue
    }

    It 'keeps the note that it turned the optional feature on until all of it goes' {
        Save-State -Record @{ FeatureTurnedOn = 'true'; ConfigFileHash = 'x' }
        Remove-State
        Get-Recorded -Name FeatureTurnedOn | Should -Be 'true'
        Get-Recorded -Name ConfigFileHash | Should -BeNullOrEmpty
        Remove-State -All
        Test-Path -LiteralPath 'HKLM:\SOFTWARE\HyperI\Sysmon' | Should -BeFalse
    }

    It 'installs the new one while a PowerShell session has read its events' {
        $new = Join-Path $script:Work 'new'
        New-Item -ItemType Directory -Path $new | Out-Null
        $source = Join-Path $new (Split-Path -Leaf $script:Before.Path)
        Copy-Item -LiteralPath $script:Before.Path -Destination $source
        $reader = Start-Job -ScriptBlock { (Get-WinEvent -LogName $using:Log -MaxEvents 1).Message; Start-Sleep -Seconds 300 }
        try {
            for ($i = 0; $i -lt 60 -and -not (Receive-Job -Job $reader -Keep); $i++) { Start-Sleep -Milliseconds 500 }
            Receive-Job -Job $reader | Should -Not -BeNullOrEmpty
            Switch-Sysmon -Installed $script:Before.Path -Source $source -Config $script:Low -Staging $script:Work
        }
        finally { Remove-Job -Job $reader -Force }
        (Get-Service -Name $script:Before.Name).Status | Should -Be 'Running'
        Get-LoadedConfigHash | Should -Be (Get-FileHash -LiteralPath $script:Low -Algorithm SHA256).Hash
    }

    It 'says so when neither goes back, and keeps no record' {
        # A folder where the program goes stops the old one going back.
        $blocker = Join-Path $script:Work 'blocker.cmd'
        Set-Content -LiteralPath $blocker -Value "@mkdir `"$($script:Before.Path)`" 2>nul", '@echo the driver is blocked', '@exit /b 5'
        try {
            { Switch-Sysmon -Installed $script:Before.Path -Source $blocker -Config $script:Low -Staging $script:Work } |
                Should -Throw 'This host has no Sysmon*the driver is blocked*'
        }
        # Where Sysmon's own uninstall crashes, no folder is there to remove, and an error here would hide the crash.
        finally { Remove-Item -LiteralPath $script:Before.Path -Recurse -Force -ErrorAction SilentlyContinue }
        Get-InstalledSysmon | Should -BeNullOrEmpty
        Get-Recorded -Name ConfigFileHash | Should -BeNullOrEmpty
    }

    It 'asks for a restart while Windows still lists a service whose key is gone' {
        # Sysmon64 is looked for first.
        if (Get-InstalledSysmon) { & $script:Installer -Uninstall | Out-Null }
        $key = 'HKLM:\SYSTEM\CurrentControlSet\Services\Sysmon64a'
        & sc.exe create Sysmon64a binPath= "$env:SystemRoot\System32\svchost.exe" | Out-Null
        try {
            Remove-Item -LiteralPath $key -Recurse -Force
            { Get-InstalledSysmon } | Should -Throw $RestartFirst
        }
        finally {
            New-Item -Path $key -Force | Out-Null
            & sc.exe delete Sysmon64a | Out-Null
        }
        Get-InstalledSysmon | Should -BeNullOrEmpty
    }

    Context 'reading a zip' {
        BeforeAll {
            $script:Staging = Join-Path $script:Work 'staging'
            New-Item -ItemType Directory -Path $script:Staging | Out-Null
            $script:Zip = Join-Path $script:Work 'crafted.zip'
            Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
            $archive = [IO.Compression.ZipFile]::Open($script:Zip, [IO.Compression.ZipArchiveMode]::Create)
            try {
                foreach ($name in 'sysmon64.exe', '..\escaped.txt') {
                    $writer = New-Object IO.StreamWriter($archive.CreateEntry($name).Open())
                    try { $writer.Write("content of $name") } finally { $writer.Dispose() }
                }
            }
            finally { $archive.Dispose() }
        }

        It 'takes the program and nothing else' {
            $file = Copy-SysmonSource -Source $script:Zip -Name 'Sysmon64.exe' -Staging $script:Staging
            Get-Content -LiteralPath $file | Should -Be 'content of sysmon64.exe'
            (Get-ChildItem -LiteralPath $script:Staging).Name | Should -Be 'Sysmon64.exe'
            Test-Path -LiteralPath (Join-Path $script:Work 'escaped.txt') | Should -BeFalse
        }

        It 'downloads over <Used> where the session allows <Allowed>, and puts that back' -ForEach @(
            @{ Allowed = 'Tls'; Used = 'Tls12' }
            @{ Allowed = 'Tls, Tls11, Tls13'; Used = 'Tls12, Tls13' }
            @{ Allowed = 'SystemDefault'; Used = 'SystemDefault' }
        ) {
            Mock Invoke-WebRequest { $script:Protocols = [Net.ServicePointManager]::SecurityProtocol; throw 'no network' }
            $before = [Net.ServicePointManager]::SecurityProtocol
            try {
                [Net.ServicePointManager]::SecurityProtocol = $Allowed
                { Copy-SysmonSource -Source 'https://example.com/Sysmon.zip' -Name 'Sysmon64a.exe' -Staging $script:Staging } | Should -Throw 'no network'
                [string]$script:Protocols | Should -Be $Used
                [string][Net.ServicePointManager]::SecurityProtocol | Should -Be $Allowed
            }
            finally { [Net.ServicePointManager]::SecurityProtocol = $before }
        }

        It 'refuses <Why>' -ForEach @(
            @{ Why = 'a zip without the program'; Source = 'crafted.zip'; Message = '*holds no Sysmon64a.exe*' }
            @{ Why = 'a download that is not HTTPS'; Source = 'http://example.com/Sysmon.zip'; Message = '*not HTTPS*' }
        ) {
            if ($Source -notlike 'http*') { $Source = Join-Path $script:Work $Source }
            { Copy-SysmonSource -Source $Source -Name 'Sysmon64a.exe' -Staging $script:Staging } | Should -Throw $Message
        }
    }
}

Describe 'Install-HyperiSysmon -Uninstall' {
    BeforeAll {
        $script:Since = Get-Date
        $script:Removed = & $script:Installer -Uninstall
    }

    It 'uninstalls Sysmon and its driver' {
        $script:Removed.Action | Should -Be 'Uninstalled'
        Get-CimInstance -ClassName Win32_Service -Filter "Name='$script:Program'" | Should -BeNullOrEmpty
        Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\SysmonDrv' | Should -BeFalse
    }

    It 'takes its rules off first, as Sysmon can crash where it has any' {
        @(Get-WinEvent -FilterHashtable @{ Path = $script:Removed.Kept; Id = 16; StartTime = $script:Since }).Count | Should -Be 1
    }

    It 'removes what it recorded' {
        Test-Path -LiteralPath 'HKLM:\SOFTWARE\HyperI\Sysmon' | Should -BeFalse
    }

    It 'names the file that has the events' {
        Test-Path -LiteralPath $script:Removed.Kept | Should -BeTrue
        $script:Removed.Kept | Should -Be "$env:SystemRoot\System32\winevt\Logs\Microsoft-Windows-Sysmon%4Operational.evtx"
    }

    It 'reports NotInstalled when run again' {
        (& $script:Installer -Uninstall).Action | Should -Be 'NotInstalled'
    }

    It 'records nothing when an install fails' {
        { & $script:Installer -Profiles low -SysmonSource 'C:\none' -AcceptEula } | Should -Throw '*source not found*'
        Test-Path -LiteralPath 'HKLM:\SOFTWARE\HyperI\Sysmon' | Should -BeFalse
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
        function Get-Refresh {
            # The policy refreshes gpupdate asked for since a time.
            param([datetime]$Since)
            return @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-GroupPolicy/Operational'; Id = 4004; StartTime = $Since } -ErrorAction SilentlyContinue)
        }
        $script:Forwarding = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding'
        New-Item -Path "$script:Forwarding\SubscriptionManager" -Force | Out-Null
        New-ItemProperty -LiteralPath "$script:Forwarding\SubscriptionManager" -Name 1 -Value 'Server=http://wec.invalid:5985/wsman/SubscriptionManager/WEC,Refresh=3600' | Out-Null
        $script:Since = Get-Date
        $script:FromFolder = & $script:Installer -Profiles low -SysmonSource $script:Source -AcceptEula
    }

    AfterAll {
        Remove-Item -LiteralPath $script:Forwarding -Recurse
        & $script:Installer -Uninstall | Out-Null
        Remove-Item -LiteralPath $script:Source -Recurse -Force
    }

    It 'installs Sysmon from the folder' {
        $script:FromFolder.Action | Should -Be 'Installed'
        $script:FromFolder.AttackLabels | Should -Be 'false'
        Get-CimInstance -ClassName Win32_Service -Filter "Name='$script:Program'" | Should -Not -BeNullOrEmpty
    }

    It 'has a host that forwards subscribe again, and not for a second run' {
        $deadline = (Get-Date).AddSeconds(30)
        while (-not (Get-Refresh -Since $script:Since) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
        @(Get-Refresh -Since $script:Since).Count | Should -Be 1
        (& $script:Installer -Profiles low -SysmonSource $script:Source -AcceptEula).Action | Should -Be 'Unchanged'
        Start-Sleep -Seconds 2
        @(Get-Refresh -Since $script:Since).Count | Should -Be 1
    }

    It 'refuses another Microsoft program under Sysmon''s name' {
        $impostor = Join-Path $env:SystemRoot ('Temp\hp' + [guid]::NewGuid().ToString('N').Substring(0, 12))
        New-Item -ItemType Directory -Path $impostor | Out-Null
        try {
            Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') -Destination (Join-Path $impostor "$script:Program.exe")
            { & $script:Installer -Profiles medium -SysmonSource $impostor -AcceptEula } | Should -Throw '*not Sysinternals Sysmon*'
            (Get-CimInstance -ClassName Win32_Service -Filter "Name='$script:Program'").PathName | Should -BeLike "*\$script:Program.exe*"
        }
        finally { Remove-Item -LiteralPath $impostor -Recurse -Force }
    }
}

BeforeDiscovery {
    $HasBuiltInSysmon = [bool](Get-WindowsOptionalFeature -Online -FeatureName Sysmon -ErrorAction SilentlyContinue)
}

Describe 'Install-HyperiSysmon -UseBuiltIn beside the Sysinternals Sysmon' -Skip:(-not $HasBuiltInSysmon) {
    BeforeAll {
        $script:First = & $script:Installer -Profiles low -AcceptEula
        $script:High = Join-Path $script:Sysmon 'hyperi-sysmon-high.xml'
        $script:Preview = @(& $script:Installer -Profiles high -UseBuiltIn -AcceptEula -WhatIf)
        $script:AfterPreview = (Get-WindowsOptionalFeature -Online -FeatureName Sysmon).State, (Get-Service -Name $script:Program).Status
        $newer = Join-Path $env:SystemRoot ('Temp\hp' + [guid]::NewGuid().ToString('N').Substring(0, 12) + '.xml')
        New-NewerConfig -From $script:High -To $newer
        try { & $script:Installer -ConfigPath $newer -UseBuiltIn -AcceptEula | Out-Null; $script:Failure = '' }
        catch { $script:Failure = $_.Exception.Message }
        finally { Remove-Item -LiteralPath $newer }
        $script:Running = (Get-CimInstance -ClassName Win32_Service -Filter "Name='$script:Program'").State
        $script:Recorded = (Get-Item -LiteralPath 'HKLM:\SOFTWARE\HyperI\Sysmon').Property
        $script:Second = & $script:Installer -Profiles high -UseBuiltIn -AcceptEula
    }

    AfterAll { & $script:Installer -Uninstall | Out-Null }

    It 'goes back when neither can read the config, and records only that it turned the feature on' {
        $script:Failure | Should -BeLike "*is back, running Sysmon's default config*"
        $script:Running | Should -Be 'Running'
        $script:Recorded | Should -Be 'FeatureTurnedOn' -Because '-Uninstall turns the feature off again'
    }

    It 'changes to the built-in one with this config' {
        $script:First.BuiltIn | Should -BeFalse
        $script:Preview | Should -BeNullOrEmpty
        "$($script:AfterPreview)" | Should -Be 'Disabled Running'
        $script:Second.BuiltIn | Should -BeTrue
        $script:Second.Action | Should -Be 'Installed'
        (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\HyperI\Sysmon').ConfigFileHash | Should -Be (Get-FileHash -LiteralPath $script:High -Algorithm SHA256).Hash
        Get-CimInstance -ClassName Win32_Service -Filter "Name='$script:Program'" | Should -BeNullOrEmpty
    }

    It 'turns the feature off again with -Uninstall' {
        (& $script:Installer -Uninstall).Action | Should -Be 'Uninstalled'
        (Get-WindowsOptionalFeature -Online -FeatureName Sysmon).State | Should -BeIn 'Disabled', 'DisablePending'
        Test-Path -LiteralPath 'HKLM:\SOFTWARE\HyperI\Sysmon' | Should -BeFalse
        (& $script:Installer -Uninstall).Action | Should -Be 'NotInstalled'
    }
}

Describe "Install-HyperiSysmon where Windows' built-in Sysmon runs" -Skip:(-not $HasBuiltInSysmon) {
    BeforeAll {
        # Needs the Sysinternals one gone, as the two can't run together.
        Enable-WindowsOptionalFeature -Online -FeatureName Sysmon -NoRestart | Out-Null
        $ErrorActionPreference = 'Continue'
        & "$env:SystemRoot\System32\sysmon.exe" -accepteula -i 2>&1 | Out-Null
        $script:OnBuiltIn = & $script:Installer -Profiles low -AcceptEula
    }

    AfterAll {
        & $script:Installer -Uninstall | Out-Null
        Disable-WindowsOptionalFeature -Online -FeatureName Sysmon -NoRestart | Out-Null
    }

    It 'loads the config into it' {
        $script:OnBuiltIn.BuiltIn | Should -BeTrue
        $script:OnBuiltIn.Action | Should -Be 'ConfigUpdated'
    }

    It 'finds it from a 32-bit PowerShell' {
        $said = & "$env:SystemRoot\SysWOW64\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -Command "& '$($script:Installer)' -Profiles low -AcceptEula | ConvertTo-Json"
        $again = $said -join "`n" | ConvertFrom-Json
        $again.BuiltIn | Should -BeTrue
        $again.Action | Should -Be 'Unchanged'
    }

    It 'leaves it in place and installs no Sysinternals Sysmon' {
        (Get-CimInstance -ClassName Win32_Service -Filter "Name='Sysmon'").PathName | Should -BeLike '*\system32\sysmon.exe*'
        Get-CimInstance -ClassName Win32_Service -Filter "Name='$script:Program'" | Should -BeNullOrEmpty
    }

    It 'leaves the feature on with -Uninstall, as somebody else turned it on' {
        (& $script:Installer -Uninstall).Action | Should -Be 'Uninstalled'
        (Get-WindowsOptionalFeature -Online -FeatureName Sysmon).State | Should -Be 'Enabled'
    }
}
