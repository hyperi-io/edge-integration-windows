<#
Builds the WEF setup window without showing it, checks it matches the scripts it runs, and
runs the setup scripts. Run elevated on a disposable host: it turns on registry auditing, adds
audit entries to the Run keys, starts the collector service and changes the WinRM URL ACLs.
#>
#Requires -RunAsAdministrator

BeforeAll {
    $script:Wef = Join-Path $PSScriptRoot '..\wef'
}

Describe 'Start-HyperiWefSetup' {
    BeforeAll {
        $script:Form = & (Join-Path $script:Wef 'Start-HyperiWefSetup.ps1') -NoShow
    }

    AfterAll { $script:Form.Dispose() }

    It 'shows the tabs for a <Mode> collector' -ForEach @(
        @{ Mode = 'Windows'; Titles = 'Windows collector', 'Group policy', 'Flow test', 'Check' }
        @{ Mode = 'Linux'; Titles = 'Linux collector identity', 'Group policy', 'Flow test', 'Check' }
    ) {
        $script:Form.Controls.Find($Mode, $true)[0].Checked = $true
        $tabs = $script:Form.Controls | Where-Object { $_ -is [Windows.Forms.TabControl] }
        @($tabs.TabPages | ForEach-Object { $_.Text }) | Should -Be $Titles
    }

    # Needs a desktop session at 1080 high. An ssh session has no desktop to measure against.
    It 'fits every <Mode> tab without scrolling' -Tag 'Desktop' -ForEach @(
        @{ Mode = 'Windows' }
        @{ Mode = 'Linux' }
    ) {
        $script:Form.Show()
        try {
            $script:Form.Controls.Find($Mode, $true)[0].Checked = $true
            $tabs = $script:Form.Controls | Where-Object { $_ -is [Windows.Forms.TabControl] }
            # Every tab is measured before any fails, so one run names all that overflow.
            $over = foreach ($page in $tabs.TabPages) {
                $tabs.SelectedTab = $page
                [Windows.Forms.Application]::DoEvents()
                $content = $page.Controls.Find('Content', $true)[0]
                $fields = $page.Controls.Find('Fields', $true)[0]
                if ($fields.PreferredSize.Height -gt $content.ClientSize.Height) { "$($page.Text) needs $($fields.PreferredSize.Height) of $($content.ClientSize.Height)" }
            }
            @($over) | Should -BeNullOrEmpty
        }
        finally { $script:Form.Hide() }
    }

    It 'builds the subscription manager value from its parts' {
        $script:Form.Controls.Find('Windows', $true)[0].Checked = $true
        $tabs = $script:Form.Controls | Where-Object { $_ -is [Windows.Forms.TabControl] }
        $page = $tabs.TabPages | Where-Object { $_.Text -eq 'Group policy' }
        $fqdn = $page.Controls.Find('Fqdn', $true)[0]
        $fqdn.Text = 'wec.example.com'
        $page.Controls.Find('Sets', $true)[0].Text | Should -Be 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60'
    }

    It 'offers only parameters <Script> takes' -ForEach @(
        @{ Script = 'Install-HyperiWecServer.ps1' }
        @{ Script = 'Test-HyperiWefFlow.ps1' }
        @{ Script = 'New-HyperiWefGpo.ps1' }
        @{ Script = 'New-HyperiCollectorIdentity.ps1' }
        @{ Script = 'Test-HyperiWefSetup.ps1' }
    ) {
        $tab = @($script:Form.Tag) | Where-Object { $_.Script -eq $Script }
        $tab | Should -Not -BeNullOrEmpty
        $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $script:Wef $Script), [ref]$null, [ref]$null)
        $parameters = $ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath }
        foreach ($field in $tab.Fields) { $parameters | Should -Contain $field.Name }
    }
}

Describe 'Test-HyperiWefSetup' {
    BeforeAll { $script:Checker = Join-Path $script:Wef 'Test-HyperiWefSetup.ps1' }

    It 'fails a malformed subscription manager setting' {
        $result = & $script:Checker -Stage Preflight -SubscriptionManager 'http://hub:5985'
        ($result | Where-Object { $_.Check -eq 'Subscription manager' }).Result | Should -Be 'Fail'
    }

    It 'reports <Expected> on HTTPS with <What>' -ForEach @(
        @{ What = 'no IssuerCA, for Kerberos'; Rest = ''; Expected = 'Pass' }
        @{ What = 'a thumbprint'; Rest = ",IssuerCA=$('0' * 40)"; Expected = 'Pass' }
        @{ What = 'a malformed thumbprint'; Rest = ",IssuerCA=$('0' * 39)"; Expected = 'Fail' }
    ) {
        $result = & $script:Checker -Stage Preflight -SubscriptionManager "Server=https://wec.example.com:5986/wsman/SubscriptionManager/WEC,Refresh=60$Rest"
        ($result | Where-Object { $_.Check -eq 'Subscription manager' }).Result | Should -Be $Expected
    }

    It 'only warns about the GroupPolicy module when no GPO is made' {
        $result = & $script:Checker -Stage Preflight -CollectorFqdn 'wec.example.com'
        ($result | Where-Object { $_.Check -eq 'GroupPolicy module' }).Result | Should -BeIn 'Pass', 'Warn'
    }

    It 'passes the audit policy file' {
        $result = & $script:Checker -Stage Preflight
        ($result | Where-Object { $_.Check -eq 'Audit policy file' }).Result | Should -Be 'Pass'
    }

    It 'reports <What> on the collector''s certificate' -ForEach @(
        @{ What = 'a warning where this computer does not trust it'; Subject = 'localhost'; Days = 90; Expected = 'Warn'; Said = '*ECDSA P-384, 89 days left*' }
        @{ What = 'a failure where it names another server'; Subject = 'other.example.com'; Days = 90; Expected = 'Fail'; Said = "*isn't for localhost*" }
        @{ What = 'a failure where it has expired'; Subject = 'localhost'; Days = -1; Expected = 'Fail'; Said = '*expired*' }
    ) {
        $made = New-SelfSignedCertificate -DnsName $Subject -CertStoreLocation Cert:\LocalMachine\My -KeyAlgorithm ECDSA_nistP384 -CurveExport CurveName -NotBefore (Get-Date).AddDays(-30) -NotAfter (Get-Date).AddDays($Days)
        # A server in its own process, as the check blocks this one.
        $path = $made.PSPath
        $server = Start-Job -ScriptBlock {
            $certificate = Get-Item -LiteralPath $using:path
            $listener = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0)
            $listener.Start()
            $listener.LocalEndpoint.Port
            while ($true) {
                # A job can't be stopped inside AcceptTcpClient.
                while (-not $listener.Pending()) { Start-Sleep -Milliseconds 100 }
                $client = $listener.AcceptTcpClient()
                $tls = New-Object Net.Security.SslStream($client.GetStream())
                try { $tls.AuthenticateAsServer($certificate, $false, [Security.Authentication.SslProtocols]::Tls12, $false) }
                catch { Write-Verbose "$_" }
                finally { $tls.Dispose(); $client.Dispose() }
            }
        }
        try {
            $port = $null
            for ($i = 0; $i -lt 60 -and -not $port; $i++) { Start-Sleep -Milliseconds 500; $port = Receive-Job -Job $server | Select-Object -First 1 }
            $result = & $script:Checker -Stage Preflight -SubscriptionManager "Server=https://localhost:$port/wsman/SubscriptionManager/WEC,Refresh=60,IssuerCA=$('0' * 40)"
            $check = $result | Where-Object { $_.Check -eq 'Collector certificate' }
            $check.Result | Should -Be $Expected -Because ($result | Out-String -Width 250)
            $check.Detail | Should -BeLike $Said
        }
        finally {
            Remove-Job -Job $server -Force
            Remove-Item -LiteralPath $made.PSPath -Force
        }
    }

    It 'fails a server that shows no certificate' {
        $listener = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0)
        $listener.Start()
        try { $result = & $script:Checker -Stage Preflight -SubscriptionManager "Server=https://localhost:$($listener.LocalEndpoint.Port)/wsman/SubscriptionManager/WEC,Refresh=60,IssuerCA=$('0' * 40)" }
        finally { $listener.Stop() }
        ($result | Where-Object { $_.Check -eq 'Collector certificate' }).Result | Should -Be 'Fail'
    }

    It 'reads the subscription from the first field of events 100, 101 and 102' {
        $provider = (Get-WinEvent -ListLog 'Microsoft-Windows-Forwarding/Operational').OwningProviderName
        $events = (Get-WinEvent -ListProvider $provider).Events | Where-Object { $_.Id -in 100, 101, 102 -and $_.Description }
        # An id can have more than one version. Windows writes the ones that have text.
        @($events.Id | Sort-Object -Unique) | Should -Be 100, 101, 102
        foreach ($described in $events) { $described.Description | Should -Match 'subscription %1\b' -Because "$($described.Id): $($described.Template)" }
    }

    It 'says what to do for each subscription as it stands' {
        $logged = { param($Id, $Name, $Minutes) [pscustomobject]@{ Id = $Id; TimeCreated = (Get-Date).AddMinutes(-$Minutes); Message = "event $Id for $Name"; Properties = @([pscustomobject]@{ Value = $Name }) } }
        $log = @((& $logged 100 'hyperi-wef' 1), (& $logged 101 'hyperi-wef-urgent' 2), (& $logged 102 'hyperi-wef-tls' 3), (& $logged 101 'hyperi-wef' 4))
        Set-Item -Path 'function:Get-WinEvent' -Value { $log }.GetNewClosure()
        $result = @(& $script:Checker -Stage Host)
        ($result | Where-Object { $_.Check -eq 'Subscription hyperi-wef' }).Result | Should -Be 'Pass'
        $urgent = $result | Where-Object { $_.Check -eq 'Subscription hyperi-wef-urgent' }
        $urgent.Result | Should -Be 'Warn'
        $urgent.Detail | Should -BeLike '*restart*'
        ($result | Where-Object { $_.Check -eq 'Subscription hyperi-wef-tls' }).Detail | Should -BeLike '*event 102 for hyperi-wef-tls'
    }

    It 'reports every host check on a host with no WEF GPO' {
        $result = @(& $script:Checker -Stage Host)
        $result.Check | Should -Contain 'Forwarding'
        $result.Check | Should -Contain 'Event Log Readers'
        ($result | Where-Object { $_.Check -eq 'Forwarding' }).Result | Should -Be 'Fail'
    }
}

Describe 'Set-HyperiRunKeyAudit' {
    BeforeAll {
        $script:RunKeys = 'Run', 'RunOnce'
        function Get-KeySddl {
            param([string]$Name, [string]$Section)
            (Get-Acl -Path "Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\$Name" -Audit).GetSecurityDescriptorSddlForm($Section)
        }
        $script:Before = @{}
        foreach ($name in $script:RunKeys) { $script:Before[$name] = Get-KeySddl -Name $name -Section 'Access' }
        & auditpol.exe /set /subcategory:'{0CCE921E-69AE-11D9-BED3-505054503030}' /success:enable | Out-Null
        $script:First = @(& (Join-Path $script:Wef 'Set-HyperiRunKeyAudit.ps1'))
        $script:Second = @(& (Join-Path $script:Wef 'Set-HyperiRunKeyAudit.ps1'))
    }

    It 'adds the audit entry, then leaves it alone' {
        ($script:First | Where-Object { $_.Action -eq 'Added' }).Count | Should -Be 2
        ($script:Second | Where-Object { $_.Action -eq 'Unchanged' }).Count | Should -Be 2
    }

    It 'keeps the permissions of <_>' -ForEach 'Run', 'RunOnce' {
        Get-KeySddl -Name $_ -Section 'Access' | Should -Be $script:Before[$_]
    }

    It 'logs Security event 4657 for a new Run value' {
        $marker = 'hp' + [guid]::NewGuid().ToString('N').Substring(0, 12)
        $key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
        $since = (Get-Date).AddSeconds(-1)
        Set-ItemProperty -LiteralPath $key -Name $marker -Value 'probe'
        Remove-ItemProperty -LiteralPath $key -Name $marker
        $found = $null
        for ($i = 0; $i -lt 20 -and -not $found; $i++) {
            $found = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4657; StartTime = $since } -ErrorAction SilentlyContinue |
                Where-Object { $_.ToXml() -match $marker } | Select-Object -First 1
            if (-not $found) { Start-Sleep -Seconds 1 }
        }
        $found | Should -Not -BeNullOrEmpty
    }
}

Describe 'Install-HyperiWecServer' {
    BeforeAll {
        $script:Installer = Join-Path $script:Wef 'Install-HyperiWecServer.ps1'
        function Get-Written {
            param([string]$Folder, [string]$Id)
            [xml]$subscription = Get-Content -LiteralPath (Join-Path $Folder "$Id.xml") -Raw
            $root = $subscription.Subscription
            [xml]$query = $root.Query.'#cdata-section'
            [pscustomobject]@{ Root = $root; Ids = @($query.QueryList.Query | ForEach-Object { $_.Id }); Query = $query }
        }
    }

    It 'splits the <Level> level into an urgent and a bulk subscription' -ForEach @(
        @{ Level = 'low'; File = 'hyperi-wef-low.xml'; Name = 'hyperi-wef' }
        @{ Level = 'medium'; File = 'hyperi-wef-medium.xml'; Name = 'hyperi-wef' }
        @{ Level = 'high'; File = 'hyperi-wef-high.xml'; Name = 'hyperi-wef' }
    ) {
        $folder = Join-Path $TestDrive "split-$Level"
        & $script:Installer -Level $Level -SubscriptionPath $folder | Out-Null
        # A host can't create a subscription with no queries (event 102, error 15001), so none is written.
        foreach ($subscriptionFile in Get-ChildItem -LiteralPath $folder -Filter *.xml) { @((Get-Written -Folder $folder -Id $subscriptionFile.BaseName).Ids).Count | Should -BeGreaterThan 0 }
        $urgent = Get-Written -Folder $folder -Id "$Name-urgent"
        $bulk = if (Test-Path -LiteralPath (Join-Path $folder "$Name.xml")) { Get-Written -Folder $folder -Id $Name }
        [xml]$source = Get-Content -LiteralPath (Join-Path $script:Wef $File) -Raw
        $all = @($source.QueryList.Query | ForEach-Object { $_.Id })
        $bulkIds = if ($bulk) { @($bulk.Ids) } else { @() }
        (@($urgent.Ids) + $bulkIds | Sort-Object { [int]$_ }) | Should -Be ($all | Sort-Object { [int]$_ })
        @($urgent.Ids | Where-Object { $bulkIds -contains $_ }) | Should -BeNullOrEmpty
        $urgent.Query.OuterXml | Should -Match "HyperI-WEF-Test"
        foreach ($written in @(@{ Item = $urgent; Latency = '300000' }, @{ Item = $bulk; Latency = '7200000' } | Where-Object { $_.Item })) {
            $root = $written.Item.Root
            $root.SubscriptionType | Should -Be 'SourceInitiated'
            $root.ConfigurationMode | Should -Be 'Custom'
            $root.Delivery.Batching.MaxLatencyTime | Should -Be $written.Latency
            $root.Delivery.PushSettings.Heartbeat.Interval | Should -Be $written.Latency
            $root.ContentFormat | Should -Be 'RenderedText'
            $root.ReadExistingEvents | Should -Be 'false'
            $root.AllowedSourceDomainComputers | Should -Be 'O:NSG:NSD:(A;;GA;;;DC)(A;;GA;;;DD)'
        }
    }

    It 'writes one <Mode> subscription with every query' -ForEach @(
        @{ Mode = 'MinLatency' }
        @{ Mode = 'Normal' }
    ) {
        $folder = Join-Path $TestDrive "single-$Mode"
        & $script:Installer -DeliveryMode $Mode -ContentFormat Events -SubscriptionPath $folder | Out-Null
        @(Get-ChildItem -LiteralPath $folder -Filter *.xml).Count | Should -Be 2
        $written = Get-Written -Folder $folder -Id 'hyperi-wef'
        [xml]$source = Get-Content -LiteralPath (Join-Path $script:Wef 'hyperi-wef-medium.xml') -Raw
        $written.Ids.Count | Should -Be @($source.QueryList.Query).Count
        $written.Root.ConfigurationMode | Should -Be $Mode
        $written.Root.ContentFormat | Should -Be 'Events'
    }

    It 'sends the <Overlay> overlay to <Allowed> only' -ForEach @(
        @{ Overlay = 'dc'; Parameter = 'DnsServerGroup'; Value = 'S-1-5-21-1-2-3-1234'; Path = 'Microsoft-Windows-DNSServer/Audit'; Allowed = '(A;;GA;;;DD)(A;;GA;;;S-1-5-21-1-2-3-1234)' }
        @{ Overlay = 'webserver'; Parameter = 'WebServerGroup'; Value = 'S-1-5-21-1-2-3-1234'; Path = 'Microsoft-IIS-Configuration/Operational'; Allowed = '(A;;GA;;;S-1-5-21-1-2-3-1234)' }
        @{ Overlay = 'sql'; Parameter = 'SqlServerGroup'; Value = 'S-1-5-21-1-2-3-1234'; Path = 'Application'; Allowed = '(A;;GA;;;S-1-5-21-1-2-3-1234)' }
        @{ Overlay = 'tls'; Parameter = 'TlsCheck'; Value = $true; Path = 'HyperI-Compliance'; Allowed = '(A;;GA;;;DC)(A;;GA;;;DD)' }
    ) {
        $folder = Join-Path $TestDrive $Overlay
        $asked = @{ $Parameter = $Value }
        & $script:Installer @asked -SubscriptionPath $folder | Out-Null
        $written = Get-Written -Folder $folder -Id "hyperi-wef-$Overlay"
        [xml]$source = Get-Content -LiteralPath (Join-Path $script:Wef "hyperi-wef-overlay-$Overlay.xml") -Raw
        $written.Ids.Count | Should -Be @($source.QueryList.Query).Count
        $written.Query.QueryList.Query.Path | Should -Contain $Path
        $written.Root.Delivery.Batching.MaxLatencyTime | Should -Be '300000'
        $written.Root.AllowedSourceDomainComputers | Should -Be "O:NSG:NSD:$Allowed"
        # The TLS check's first results are in its log before a host can join, and no other overlay sends old events.
        $written.Root.ReadExistingEvents | Should -Be $(if ($Overlay -eq 'tls') { 'true' } else { 'false' })
    }

    It 'writes no subscription file under -WhatIf' {
        $folder = Join-Path $TestDrive 'whatif'
        & $script:Installer -SubscriptionPath $folder -WhatIf | Out-Null
        Test-Path -LiteralPath $folder | Should -BeFalse
    }

    It 'leaves out the webserver, sql and tls overlays unasked' {
        $folder = Join-Path $TestDrive 'no-groups'
        & $script:Installer -SubscriptionPath $folder | Out-Null
        Test-Path -LiteralPath (Join-Path $folder 'hyperi-wef-webserver.xml') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $folder 'hyperi-wef-sql.xml') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $folder 'hyperi-wef-tls.xml') | Should -BeFalse
    }
}

# On a domain controller the SYSVOL share is the real one.
Describe 'New-HyperiWefGpo -TlsCheck' -Skip:([bool](Get-SmbShare -Name 'SYSVOL' -ErrorAction SilentlyContinue)) {
    BeforeAll {
        # Stand-ins for the domain: SYSVOL is a share on this host, and the directory is this table.
        $GpoStandIn = @{ Made = @{}; Object = $null; Shared = $false; Logs = @(); Values = @(); Audit = @{}; Classes = @{ user = [guid]::NewGuid(); computer = [guid]::NewGuid(); dnsNode = [guid]::NewGuid() } }
        $share = Join-Path $TestDrive 'sysvol'
        New-Item -ItemType Directory -Path $share | Out-Null
        New-SmbShare -Name 'SYSVOL' -Path $share -FullAccess "$env:USERDOMAIN\$env:USERNAME" | Out-Null
        $GpoStandIn.Shared = $true
        $commands = @{
            'Get-ADDomain'             = { [pscustomobject]@{ PDCEmulator = $env:COMPUTERNAME; DNSRoot = 'localhost'; DistinguishedName = 'DC=example,DC=com' } }
            'Get-GPO'                  = { $GpoStandIn.Made[$args[3]] }
            'New-GPO'                  = {
                $made = [pscustomobject]@{ DisplayName = $args[3]; Id = [guid]::NewGuid(); GpoStatus = 'AllSettingsEnabled' }
                $GpoStandIn.Made[$args[3]] = $made
                $GpoStandIn.Object = [pscustomobject]@{ gPCMachineExtensionNames = ''; versionNumber = 0 }
                $made
            }
            'Get-ADObject'             = {
                $filter = if ($args -contains '-Filter') { "$($args[[array]::IndexOf($args, '-Filter') + 1])" } else { '' }
                if ($filter -match "\AlDAPDisplayName -eq '(.+)'\z") { if ($GpoStandIn.Classes.ContainsKey($Matches[1])) { [pscustomobject]@{ schemaIDGUID = $GpoStandIn.Classes[$Matches[1]].ToByteArray() } } }
                elseif ($filter) { $true }
                else { $GpoStandIn.Object }
            }
            'Get-ADRootDSE'            = { [pscustomobject]@{ schemaNamingContext = 'CN=Schema,CN=Configuration,DC=example,DC=com'; namingContexts = 'DC=example,DC=com', 'DC=DomainDnsZones,DC=example,DC=com' } }
            # Each object's security as the directory holds it, in bytes.
            'Get-Acl'                  = {
                $acl = New-Object DirectoryServices.ActiveDirectorySecurity
                if ($GpoStandIn.Audit.ContainsKey($args[1])) { $acl.SetSecurityDescriptorBinaryForm($GpoStandIn.Audit[$args[1]]) }
                $acl
            }
            'Set-Acl'                  = { $GpoStandIn.Audit[$args[1]] = $args[3].GetSecurityDescriptorBinaryForm() }
            'Set-GPRegistryValue'      = { $GpoStandIn.Values += "$($args[5] -replace '\A.*\\Windows\\(?=EventLog)') $($args[7]) $($args[11])" }
            'Set-GPPrefRegistryValue'  = { if ("$($args[7]) $($args[11]) $($args[13]) $($args[15])" -eq 'Update Enabled DWord 1') { $GpoStandIn.Logs += $args[9] -replace '\A.*\\Channels\\' } }
            'Set-ADObject'             = { foreach ($name in $args[5].Keys) { $GpoStandIn.Object.$name = $args[5][$name] } }
        }
        foreach ($name in $commands.Keys) { Set-Item -Path "function:$name" -Value $commands[$name] }
        $script:GpoScript = Join-Path $script:Wef 'New-HyperiWefGpo.ps1'
        $script:Own = Join-Path $TestDrive 'our profile.json'
        Set-Content -LiteralPath $script:Own -Value '{"schema":1,"name":"ours","version":"7","extends":"cnsa2"}'
        Set-Content -LiteralPath $script:Own -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3"
    }

    AfterAll { if ($GpoStandIn.Shared) { Remove-SmbShare -Name 'SYSVOL' -Force } }

    It 'makes one GPO with <What>, which a host can run' -ForEach @(
        @{ What = 'a built-in profile'; Prefix = 'BuiltIn'; Given = @{ TlsProfileName = 'cnsa2-strict' }; Files = 'compliance.json', 'Install-HyperiTlsCheck.ps1', 'Invoke-HyperiTlsCheck.ps1' }
        @{ What = 'a profile of your own'; Prefix = 'Own'; Given = $null; Files = 'compliance.json', 'Install-HyperiTlsCheck.ps1', 'Invoke-HyperiTlsCheck.ps1', 'profile.json' }
    ) {
        if (-not $Given) { $Given = @{ TlsProfilePath = $script:Own } }
        $made = & $script:GpoScript -TlsCheck -Prefix $Prefix @Given
        $made.DisplayName | Should -Be "$Prefix TLS check"
        # By the domain's name, which is localhost here, and never the domain controller's.
        $folder = "\\localhost\SYSVOL\localhost\Policies\{$($made.Id)}\Machine\Scripts"
        $found = Get-ChildItem -LiteralPath "$folder\Startup"
        $found.Name | Sort-Object | Should -Be ($Files | Sort-Object)
        $found | ForEach-Object { Get-Item -LiteralPath $_.FullName -Stream Zone.Identifier -ErrorAction SilentlyContinue } | Should -BeNullOrEmpty
        $GpoStandIn.Object.versionNumber | Should -Be 1
        $GpoStandIn.Object.gPCMachineExtensionNames | Should -BeLike '*{42B5FAAE-6536-11D2-AE5A-0000F87571E3}*'
        $line = Get-Content -LiteralPath "$folder\psscripts.ini" | Where-Object { $_ -like '0Parameters=*' }
        $line | Should -Be $(if ($Files -contains 'profile.json') { "0Parameters=-ProfilePath `"$folder\Startup\profile.json`"" } else { '0Parameters=-ProfileName cnsa2-strict' })
        # What Group Policy starts, with -WhatIf, so a file or a name that is wrong stops it here.
        $start = "-NoProfile -ExecutionPolicy Bypass -File `"$folder\Startup\Install-HyperiTlsCheck.ps1`" $($line -replace '\A0Parameters=') -WhatIf"
        (Start-Process -FilePath powershell.exe -ArgumentList $start -NoNewWindow -Wait -PassThru).ExitCode | Should -Be 0
    }

    It 'makes it beside the other two' {
        $made = & $script:GpoScript -SubscriptionManager 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60' -SkipPreflight -TlsCheck -Prefix 'Three'
        $made.DisplayName | Should -Be 'Three audit policy', 'Three WEF client', 'Three TLS check'
    }

    It 'turns on each log the subscription reads that Windows ships off' {
        $GpoStandIn.Logs = @()
        & $script:GpoScript -SubscriptionManager 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60' -SkipPreflight -Prefix 'Logs' | Out-Null
        $read = ([xml](Get-Content -LiteralPath (Join-Path $script:Wef 'hyperi-wef-high.xml') -Raw)).SelectNodes('//Select/@Path').Value | Sort-Object -Unique
        $off = @(Get-WinEvent -ListLog $read -ErrorAction SilentlyContinue | Where-Object { -not $_.IsEnabled }).LogName
        $off | Should -Contain 'Microsoft-Windows-TaskScheduler/Operational'
        # DNS-Client logs every lookup, so it stays off.
        $off | Where-Object { $_ -notin $GpoStandIn.Logs -and $_ -ne 'Microsoft-Windows-DNS-Client/Operational' } | Should -BeNullOrEmpty
    }

    It 'sets the Security log''s size in KB only where asked' {
        $GpoStandIn.Values = @()
        & $script:GpoScript -SubscriptionManager 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60' -SkipPreflight -Prefix 'Sized' -SecurityLogSizeMB 300 | Out-Null
        $GpoStandIn.Values | Should -Contain 'EventLog\Security MaxSize 307200'
        $GpoStandIn.Values = @()
        & $script:GpoScript -SubscriptionManager 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60' -SkipPreflight -Prefix 'Unsized' | Out-Null
        $GpoStandIn.Values | Should -Not -BeNullOrEmpty
        $GpoStandIn.Values | Where-Object { $_ -like '*MaxSize*' } | Should -BeNullOrEmpty
    }

    It 'points hosts at every collector given' {
        $GpoStandIn.Values = @()
        $given = 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60', 'Server=https://wec2.example.com:5986/wsman/SubscriptionManager/WEC,Refresh=60'
        & $script:GpoScript -SubscriptionManager $given -SkipPreflight -Prefix 'Several' | Out-Null
        @($GpoStandIn.Values | Where-Object { $_ -like '*\SubscriptionManager *' }) | Should -Be "EventLog\EventForwarding\SubscriptionManager 1 $($given[0])", "EventLog\EventForwarding\SubscriptionManager 2 $($given[1])"
    }

    It 'says the domain''s auditing changes at once, and takes its own entries away again' {
        $root = 'AD:\DC=example,DC=com'
        $zones = 'AD:\CN=MicrosoftDNS,DC=DomainDnsZones,DC=example,DC=com'
        $everyone = New-Object Security.Principal.SecurityIdentifier('S-1-1-0')
        $rules = {
            param($Path)
            $acl = New-Object DirectoryServices.ActiveDirectorySecurity
            $acl.SetSecurityDescriptorBinaryForm($GpoStandIn.Audit[$Path])
            @($acl.GetAuditRules($true, $false, [Security.Principal.SecurityIdentifier]))
        }
        # The site's own: another right on a class the script audits too, and reads of the whole domain.
        $own = New-Object DirectoryServices.ActiveDirectorySecurity
        $own.AddAuditRule((New-Object DirectoryServices.ActiveDirectoryAuditRule($everyone, [DirectoryServices.ActiveDirectoryRights]::ReadProperty, [Security.AccessControl.AuditFlags]::Failure, [DirectoryServices.ActiveDirectorySecurityInheritance]::Descendents, $GpoStandIn.Classes.user)))
        $own.AddAuditRule((New-Object DirectoryServices.ActiveDirectoryAuditRule($everyone, [DirectoryServices.ActiveDirectoryRights]::GenericRead, [Security.AccessControl.AuditFlags]::Success)))
        $GpoStandIn.Audit = @{ $root = $own.GetSecurityDescriptorBinaryForm() }
        $before = $own.GetSecurityDescriptorSddlForm('Audit')

        & $script:GpoScript -SubscriptionManager 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60' -SkipPreflight -Prefix 'Audited' -AuditReplication -AuditDirectoryChanges -WarningVariable warned -WarningAction SilentlyContinue | Out-Null
        "$warned" | Should -BeLike '*at once*-RemoveDomainAudit*'
        # Three replication rights, and two entries for each of three classes, beside the site's two.
        (& $rules $root).Count | Should -Be 11
        (& $rules $zones).Count | Should -Be 2

        $made = $GpoStandIn.Made.Count
        & $script:GpoScript -RemoveDomainAudit -AuditReplication -AuditDirectoryChanges -WarningVariable undone -WarningAction SilentlyContinue | Should -BeNullOrEmpty
        $after = New-Object DirectoryServices.ActiveDirectorySecurity
        $after.SetSecurityDescriptorBinaryForm($GpoStandIn.Audit[$root])
        $after.GetSecurityDescriptorSddlForm('Audit') | Should -Be $before
        (& $rules $zones).Count | Should -Be 0
        $undone | Should -BeNullOrEmpty
        $GpoStandIn.Made.Count | Should -Be $made
    }

    It 'changes the domain''s auditing with no collector and no GPO' {
        $GpoStandIn.Audit = @{}
        $made = $GpoStandIn.Made.Count
        & $script:GpoScript -AuditReplication -WarningAction SilentlyContinue | Should -BeNullOrEmpty
        $acl = New-Object DirectoryServices.ActiveDirectorySecurity
        $acl.SetSecurityDescriptorBinaryForm($GpoStandIn.Audit['AD:\DC=example,DC=com'])
        @($acl.GetAuditRules($true, $false, [Security.Principal.SecurityIdentifier])).Count | Should -Be 3
        $GpoStandIn.Made.Count | Should -Be $made
    }

    It 'leaves an entry it was joined with, and says so' {
        $root = 'AD:\DC=example,DC=com'
        $wider = New-Object DirectoryServices.ActiveDirectorySecurity
        $wider.AddAuditRule((New-Object DirectoryServices.ActiveDirectoryAuditRule((New-Object Security.Principal.SecurityIdentifier('S-1-1-0')), [DirectoryServices.ActiveDirectoryRights]::GenericAll, [Security.AccessControl.AuditFlags]::Success, [DirectoryServices.ActiveDirectorySecurityInheritance]::Descendents, $GpoStandIn.Classes.user)))
        $GpoStandIn.Audit = @{ $root = $wider.GetSecurityDescriptorBinaryForm() }
        & $script:GpoScript -RemoveDomainAudit -AuditDirectoryChanges -WarningVariable left -WarningAction SilentlyContinue
        "$left" | Should -BeLike 'Left on *: 1 audit entries*'
        $still = New-Object DirectoryServices.ActiveDirectorySecurity
        $still.SetSecurityDescriptorBinaryForm($GpoStandIn.Audit[$root])
        $still.GetSecurityDescriptorSddlForm('Audit') | Should -Be $wider.GetSecurityDescriptorSddlForm('Audit')
    }

    It 'adds the domain controllers'' reader and no GPO with -DomainControllerReaders by itself' {
        $before = $GpoStandIn.Made.Count
        # A preview, as the stand-in domain has no directory to write to.
        { & $script:GpoScript -DomainControllerReaders -WhatIf } | Should -Not -Throw
        $GpoStandIn.Made.Count | Should -Be $before
    }

    It 'makes no GPO for <What>' -ForEach @(
        @{ What = 'a profile name it does not have'; Given = @{ TlsCheck = $true; TlsProfileName = 'cnsa-2' }; Said = 'No built-in profile is named cnsa-2*' }
        @{ What = 'a profile that is not a JSON object'; Given = @{ TlsCheck = $true }; Text = '[1]'; Said = "*can't be used: it is not a JSON object" }
        @{ What = 'a profile that is not JSON'; Given = @{ TlsCheck = $true }; Text = '{'; Said = "*can't be used: it is not a JSON object" }
        @{ What = 'a profile with no version'; Given = @{ TlsCheck = $true }; Text = '{"schema":1,"name":"ours"}'; Said = "*can't be used: the profile is not valid" }
        @{ What = 'a profile with a name nothing knows'; Given = @{ TlsCheck = $true }; Text = '{"schema":1,"name":"ours","version":"1","groups":{"allow":["x25519x"]}}'; Said = '*x25519x is not a known name' }
        @{ What = 'a profile without -TlsCheck'; Given = @{ SubscriptionManager = 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60'; SkipPreflight = $true; TlsProfileName = 'cnsa2' }; Said = '*need -TlsCheck*' }
        @{ What = 'an undo of nothing'; Given = @{ RemoveDomainAudit = $true }; Said = '-RemoveDomainAudit needs*' }
        @{ What = 'a run that asks for none'; Given = @{}; Said = 'Give -SubscriptionManager*' }
    ) {
        $asked = $Given.Clone()
        if ($Text) {
            $asked['TlsProfilePath'] = Join-Path $TestDrive 'broken.json'
            Set-Content -LiteralPath $asked['TlsProfilePath'] -Value $Text
        }
        $before = $GpoStandIn.Made.Count
        { & $script:GpoScript @asked } | Should -Throw $Said
        $GpoStandIn.Made.Count | Should -Be $before
    }
}

Describe 'Collector on Windows Server 2019 and later' {
    # The runner has over 3.5 GB of memory, so WinRM and Wecsvc run in separate processes there.
    BeforeAll {
        # No listener and no LocalAccountTokenFilterPolicy, so setup runs WinRM quick config on a host as Windows ships.
        $script:Policy = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
        Remove-ItemProperty -Path $script:Policy -Name LocalAccountTokenFilterPolicy -ErrorAction SilentlyContinue
        Get-ChildItem -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Listener' -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force
        Stop-Service -Name WinRM -Force -ErrorAction SilentlyContinue
        $script:Setup = @(& (Join-Path $script:Wef 'Install-HyperiWecServer.ps1') -Confirm:$false)
        $script:Checks = @(& (Join-Path $script:Wef 'Test-HyperiWefSetup.ps1') -Stage Collector)
    }

    It 'grants Wecsvc on <_>' -ForEach 'http://+:5985/wsman/', 'https://+:5986/wsman/' {
        $url = $_
        (& netsh.exe http show urlacl "url=$url") -join "`n" | Should -Match 'Wecsvc'
        ($script:Checks | Where-Object { $_.Check -eq "URL ACL $url" }).Result | Should -Be 'Pass'
    }

    It 'starts the collector service' {
        (Get-Service -Name Wecsvc).Status | Should -Be 'Running'
        ($script:Checks | Where-Object { $_.Check -eq 'Collector service' }).Result | Should -Be 'Pass'
    }

    It 'names the server on every setup result' {
        $script:Setup | Should -Not -BeNullOrEmpty
        $script:Setup | ForEach-Object { $_.Server | Should -Be $env:COMPUTERNAME }
    }

    It 'adds the HTTP listener and leaves LocalAccountTokenFilterPolicy unset' {
        ($script:Setup | Where-Object { $_.Step -eq 'WinRM listener' }).Action | Should -BeLike 'Start WinRM*' -Because ($script:Setup | Format-Table Step, Action -AutoSize | Out-String -Width 250)
        @(Get-ChildItem -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Listener' | Where-Object { $_.PSChildName -like '*+HTTP' }) | Should -Not -BeNullOrEmpty
        (Get-Item -Path $script:Policy).GetValue('LocalAccountTokenFilterPolicy') | Should -BeNullOrEmpty
    }

    It 'changes a subscription in place, so each host keeps its place in its logs' {
        $id = 'hyperi-wef'
        $hosts = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\EventCollector\Subscriptions\$id\EventSources"
        $old = (& wecutil.exe gs $id /f:xml) -join "`n"
        $old | Should -Match 'RenderedText'
        # What the collector keeps for a host that has connected.
        New-Item -Path "$hosts\pc01.example.com" -Force | Out-Null
        New-ItemProperty -Path "$hosts\pc01.example.com" -Name Bookmark -Value '<BookmarkList/>' -Force | Out-Null
        try {
            $changed = & (Join-Path $script:Wef 'Install-HyperiWecServer.ps1') -ContentFormat Events -Confirm:$false
            ($changed | Where-Object { $_.Step -eq "Subscription $id" }).Action | Should -BeLike 'Change*' -Because ($changed | Format-Table Step, Action -AutoSize | Out-String -Width 250)
            (& wecutil.exe gs $id /f:xml) -join "`n" | Should -Not -Match 'RenderedText'
            (Get-ItemProperty -Path "$hosts\pc01.example.com").Bookmark | Should -Be '<BookmarkList/>'
        }
        finally {
            Remove-Item -Path "$hosts\pc01.example.com" -Force -ErrorAction SilentlyContinue
            & (Join-Path $script:Wef 'Install-HyperiWecServer.ps1') -Confirm:$false | Out-Null
        }
    }

    It 'passes a subscription only while it is active' {
        foreach ($check in @($script:Checks | Where-Object { $_.Check -like 'Subscription hyperi-wef*' })) {
            $active = @(& wecutil.exe gr ($check.Check -replace '^Subscription ') 2>$null) -match 'RunTimeStatus: Active'
            $check.Result | Should -Be $(if ($active) { 'Pass' } else { 'Fail' })
        }
    }
}

Describe 'Channel access for WEF' {
    It 'lets Event Log Readers read <_>' -ForEach 'Security', 'System', 'Application' {
        $access = (& wevtutil.exe gl $_ | Select-String 'channelAccess:').ToString()
        $access | Should -Match '\(A;[^;]*;[^;]*;[^;]*;[^;]*;(ER|S-1-5-32-573)\)'
    }
}

Describe 'New-HyperiCollectorIdentity' {
    # Stand-ins for the ActiveDirectory module: a first run, where the account doesn't exist yet.
    BeforeAll {
        function global:Get-ADDomain { [pscustomobject]@{ PDCEmulator = 'dc1.example.com'; DNSRoot = 'example.com'; DistinguishedName = 'DC=example,DC=com'; NetBIOSName = 'EXAMPLE' } }
        function global:Get-ADObject { }
        function global:Get-ADDomainController { [pscustomobject]@{ HostName = 'dc1.example.com' } }
        function global:Get-ADUser { }
        function global:New-ADUser { throw 'New-ADUser ran under -WhatIf' }
        function global:Set-ADUser { throw 'Set-ADUser ran under -WhatIf' }
    }

    AfterAll {
        foreach ($name in 'Get-ADDomain', 'Get-ADDomainController', 'Get-ADObject', 'Get-ADUser', 'New-ADUser', 'Set-ADUser') { Remove-Item -Path "Function:\global:$name" }
    }

    It 'previews a first run under -WhatIf and changes nothing' {
        $keytab = Join-Path $TestDrive 'hosts-wec.keytab'
        $result = & (Join-Path $script:Wef 'New-HyperiCollectorIdentity.ps1') -CollectorFqdn 'Wec.Example.com' -KeytabPath $keytab -SkipPreflight -WhatIf
        $result.Principal | Should -Be 'host/wec.example.com@EXAMPLE.COM'
        $result.Spns | Should -Be 'host/wec.example.com', 'http/wec.example.com'
        Test-Path -LiteralPath $keytab | Should -BeFalse
    }

    It 'allows the account the one encryption type its keytab has a key for' {
        $asked = @{}
        $record = { param($Call, $Switch, $Name) if ($Call -contains $Switch) { $asked[$Name] = @($Call[[array]::IndexOf($Call, $Switch) + 1]) } }.GetNewClosure()
        Set-Item -Path 'function:global:New-ADUser' -Value {}
        Set-Item -Path 'function:global:Set-ADUser' -Value { & $record $args '-KerberosEncryptionType' 'Account' }.GetNewClosure()
        Set-Item -Path 'function:global:ktpass.exe' -Value {
            & $record $args '/crypto' 'Keytab'
            Set-Content -LiteralPath $args[[array]::IndexOf($args, '/out') + 1] -Value 'a keytab'
            cmd.exe /c 'exit 0'
            "keylength 32 (0x$('ab' * 32))"
        }.GetNewClosure()
        $keytab = Join-Path $TestDrive 'hosts-wec.keytab'
        try { & (Join-Path $script:Wef 'New-HyperiCollectorIdentity.ps1') -CollectorFqdn 'wec.example.com' -KeytabPath $keytab -SkipPreflight -Confirm:$false | Out-Null }
        finally { Remove-Item -Path 'Function:\global:ktpass.exe' }
        Test-Path -LiteralPath $keytab | Should -BeTrue
        $asked['Keytab'] | Should -Be 'AES256-SHA1'
        $asked['Account'] | Should -Be 'AES256'
    }
}

Describe 'New-HyperiCollectorIdentity with a password' {
    BeforeAll {
        $script:Identity = Join-Path $script:Wef 'New-HyperiCollectorIdentity.ps1'
        # Its functions alone, without running it.
        $ast = [Management.Automation.Language.Parser]::ParseFile($script:Identity, [ref]$null, [ref]$null)
        $wanted = 'Get-KerberosKey', 'Get-CheckValue', 'New-AdminOnlySecurity', 'Test-AdminOnly', 'Write-SecretFile'
        foreach ($function in $ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -in $wanted }, $false)) { . ([scriptblock]::Create($function.Extent.Text)) }
        $script:Mark = 'Signs Windows hosts in to an event collector. Made by New-HyperiCollectorIdentity.ps1 as '

        function Get-Plain { param([Security.SecureString]$Secure) (New-Object Management.Automation.PSCredential('a', $Secure)).GetNetworkCredential().Password }
        function Get-Made {
            # An account as this script leaves it.
            param([hashtable]$With = @{})
            $made = @{
                sAMAccountName = 'svc-wec'; DistinguishedName = 'CN=svc-wec,DC=example,DC=com'; Description = "$($script:Mark)svc-wec"; Enabled = $true; LockedOut = $false
                servicePrincipalName = @('http/wec.example.com'); userPrincipalName = $null; MemberOf = @(); PasswordNeverExpires = $true; AccountNotDelegated = $true
                TrustedForDelegation = $false; TrustedToAuthForDelegation = $false; 'msDS-AllowedToDelegateTo' = @(); 'msDS-SupportedEncryptionTypes' = 16; pwdLastSet = 134112345678901234
            }
            foreach ($key in $With.Keys) { $made[$key] = $With[$key] }
            [pscustomobject]$made
        }
    }

    BeforeEach {
        # Stand-ins for the ActiveDirectory module. They keep one account and every call.
        $ad = @{ Account = $null; Owners = @(); Quota = 10; Calls = @(); Password = $null; Fail = ''; Controllers = @('dc1.example.com'); Behind = ''; Down = ''; Policy = '' }
        $script:File = Join-Path $TestDrive ([guid]::NewGuid().ToString('N') + '.txt')
        $note = {
            param([string]$Name, [object[]]$Given)
            $said = @{}
            for ($i = 0; $i -lt $Given.Count; $i++) {
                $key = "$($Given[$i])".Trim('-', ':')
                if ($i + 1 -lt $Given.Count -and -not ($Given[$i + 1] -is [string] -and $Given[$i + 1].StartsWith('-'))) { $i++; $said[$key] = $Given[$i] }
                else { $said[$key] = $true }
            }
            $ad.Calls += $Name
            if ($ad.Fail -eq $Name) { throw "$Name failed" }
            $said
        }.GetNewClosure()
        $commands = @{
            'Get-ADDomain'             = { [pscustomobject]@{ PDCEmulator = 'dc1.example.com'; DNSRoot = 'example.com'; DistinguishedName = 'DC=example,DC=com'; NetBIOSName = 'EXAMPLE' } }
            'Get-ADDomainController'   = { foreach ($name in $(if ($args -contains '-Discover') { $ad.Controllers[0] } else { $ad.Controllers })) { [pscustomobject]@{ HostName = $name } } }
            'Get-Content'              = { $ad.Policy }
            'Get-ADObject'             = { if ($args -contains '-LDAPFilter') { $ad.Owners } else { [pscustomobject]@{ 'ms-DS-MachineAccountQuota' = $ad.Quota } } }
            'Get-ADUser'               = {
                if ($args[1] -eq $ad.Down) { throw 'The server is not operational' }
                # One tick apart, which a floating point number can't tell.
                if ($args[1] -eq $ad.Behind) { [pscustomobject]@{ pwdLastSet = $ad.Account.pwdLastSet - 1 } } else { $ad.Account }
            }
            'New-ADUser'               = {
                $said = & $note 'New-ADUser' $args
                $ad.Account = [pscustomobject]@{ sAMAccountName = $said.SamAccountName; DistinguishedName = "CN=$($said.Name),$($said.Path)"; Said = $said; Names = @(); Enabled = $said.Enabled; Description = $said.Description }
                $ad.Account
            }
            'Set-ADAccountPassword'    = { $ad.Password = (& $note 'Set-ADAccountPassword' $args).NewPassword }
            'Set-ADUser'               = { $said = & $note 'Set-ADUser' $args; if ($said.ServicePrincipalNames) { $ad.Account.Names += $said.ServicePrincipalNames.Add }; if ($said.Description) { $ad.Account.Description = $said.Description } }
            'Enable-ADAccount'         = { & $note 'Enable-ADAccount' $args | Out-Null; $ad.Account.Enabled = $true }
            'Remove-ADUser'            = { & $note 'Remove-ADUser' $args | Out-Null; $ad.Account = $null }
            'ktpass.exe'               = { & $note 'ktpass.exe' $args | Out-Null }
        }
        foreach ($name in $commands.Keys) { Set-Item -Path "function:$name" -Value $commands[$name].GetNewClosure() }
    }

    It 'makes the key in RFC 3962 for <Rounds> rounds' -ForEach @(
        @{ Rounds = 1; Secret = 'password'; Salt = 'ATHENA.MIT.EDUraeburn'; Key = 'fe697b52bc0d3ce14432ba036a92e65bbb52280990a2fa27883998d72af30161' }
        @{ Rounds = 1200; Secret = 'password'; Salt = 'ATHENA.MIT.EDUraeburn'; Key = '55a6ac740ad17b4846941051e1e8b0a7548d93b0ab30a8bc3ff16280382b8c2a' }
        @{ Rounds = 1200; Secret = 'X' * 64; Salt = 'pass phrase equals block size'; Key = '89adee3608db8bc71f1bfbfe459486b05618b70cbae22092534e56c553ba4b34' }
    ) {
        $made = Get-KerberosKey -Secret $Secret -Salt $Salt -Rounds $Rounds
        ([BitConverter]::ToString($made) -replace '-').ToLowerInvariant() | Should -Be $Key
    }

    It 'returns the check value a collector makes from the same settings' {
        # Made up, and worked out apart from this script with Python and OpenSSL.
        $made = Get-KerberosKey -Secret ('Fa1rDinkum' * 6 + 'Ab12') -Salt 'CORP.EXAMPLE.COMsvc-wec'
        ([BitConverter]::ToString($made) -replace '-').ToLowerInvariant() | Should -Be 'b58214c655983ec3d64cf22be7045113921650e41f223ad57da789da2438fb0d'
        Get-CheckValue -Key $made | Should -Be '96dba797'
    }

    It 'creates the account with the http/ names alone, and turns it on last' {
        $result = & $script:Identity -CollectorFqdn 'Wec.Example.com', 'wec2.example.com' -AccountName 'svc-wec' -PasswordFile $script:File -Confirm:$false
        $secret = [IO.File]::ReadAllText($script:File)
        $secret | Should -MatchExactly '\A[A-Za-z0-9]{64}\z'
        Get-Plain $ad.Password | Should -BeExactly $secret
        $ad.Calls | Should -Be 'New-ADUser', 'Set-ADAccountPassword', 'Set-ADUser', 'Enable-ADAccount'
        $ad.Account.Names | Should -Be 'http/wec.example.com', 'http/wec2.example.com'
        $ad.Account.Said.Enabled | Should -BeFalse
        $ad.Account.Said.KerberosEncryptionType | Should -Be 'AES256'
        $ad.Account.Said.AccountNotDelegated | Should -BeTrue
        $ad.Account.Said.Keys | Should -Not -Contain 'UserPrincipalName'
        $result.Realm, $result.Account, $result.Salt, $result.Hosts | Should -BeExactly 'EXAMPLE.COM', 'svc-wec', 'EXAMPLE.COMsvc-wec', '*.example.com'
        $result.CheckValue | Should -Be (Get-CheckValue -Key (Get-KerberosKey -Secret $secret -Salt 'EXAMPLE.COMsvc-wec'))
        $result | Out-String -Width 500 | Should -Not -Match $secret
    }

    It 'writes a password file only administrators can open' {
        & $script:Identity -CollectorFqdn 'wec.example.com' -PasswordFile $script:File -Confirm:$false | Out-Null
        $acl = Get-Acl -LiteralPath $script:File
        $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value | Should -Be 'S-1-5-32-544'
        $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]).IdentityReference.Value | Sort-Object | Should -Be 'S-1-5-18', 'S-1-5-32-544'
    }

    It 'changes nothing where <What>' -ForEach @(
        @{ What = 'the file exists'; Before = { Set-Content -LiteralPath $script:File -Value 'in use' }; Said = '*exists. Name a new file*' }
        @{ What = 'the account exists'; Before = { $ad.Account = Get-Made }; Said = '*-Rotate*' }
        @{ What = 'another account has the name'; Before = { $ad.Owners = @([pscustomobject]@{ sAMAccountName = 'other'; DistinguishedName = 'CN=other' }) }; Said = '*already registered to CN=other*' }
    ) {
        . $Before
        { & $script:Identity -CollectorFqdn 'wec.example.com' -PasswordFile $script:File -Confirm:$false } | Should -Throw $Said
        $ad.Calls | Should -BeNullOrEmpty
    }

    It 'leaves no account and no file when a step fails' {
        $ad.Fail = 'Set-ADUser'
        { & $script:Identity -CollectorFqdn 'wec.example.com' -PasswordFile $script:File -Confirm:$false } | Should -Throw '*Set-ADUser failed*'
        $ad.Account | Should -BeNullOrEmpty
        Test-Path -LiteralPath $script:File | Should -BeFalse
    }

    It 'previews under -WhatIf and changes nothing' {
        $result = & $script:Identity -CollectorFqdn 'wec.example.com' -PasswordFile $script:File -WhatIf
        $result.CheckValue | Should -BeNullOrEmpty
        $ad.Calls | Should -BeNullOrEmpty
        Test-Path -LiteralPath $script:File | Should -BeFalse
    }

    It 'writes a new password first, and sets it with -Apply' {
        $ad.Account = Get-Made
        $new = & $script:Identity -Rotate -AccountName 'svc-wec' -PasswordFile $script:File -Confirm:$false
        $ad.Calls | Should -BeNullOrEmpty
        $set = & $script:Identity -Rotate -Apply -AccountName 'svc-wec' -PasswordFile $script:File -Confirm:$false
        Get-Plain $ad.Password | Should -BeExactly ([IO.File]::ReadAllText($script:File))
        $set.CheckValue | Should -Be $new.CheckValue
        $set.Names | Should -Be 'http/wec.example.com'
    }

    It 'refuses to set a password where <What>' -ForEach @(
        @{ What = 'others can open the file'; Before = { $ad.Account = Get-Made; Write-SecretFile -Path $script:File -Text ('a' * 64); & icacls.exe $script:File /grant '*S-1-5-32-545:R' | Out-Null }; Said = '*more than administrators*' }
        @{ What = 'the file is not one this script wrote'; Before = { $ad.Account = Get-Made; Write-SecretFile -Path $script:File -Text 'Summer2027' }; Said = "*isn't a password file*" }
        @{ What = 'the account is not one this script made'; Before = { $ad.Account = Get-Made @{ Description = 'SQL Server' }; Write-SecretFile -Path $script:File -Text ('a' * 64) }; Said = '*left alone*' }
        @{ What = 'the account has a userPrincipalName'; Before = { $ad.Account = Get-Made @{ userPrincipalName = 'a@example.com' }; Write-SecretFile -Path $script:File -Text ('a' * 64) }; Said = '*userPrincipalName*' }
    ) {
        . $Before
        { & $script:Identity -Rotate -Apply -AccountName 'svc-wec' -PasswordFile $script:File -Confirm:$false } | Should -Throw $Said
        $ad.Calls | Should -BeNullOrEmpty
    }

    It 'makes no keytab for an account <What>' -ForEach @(
        @{ What = 'that has a password'; With = @{}; Said = '*-PasswordFile*' }
        @{ What = 'this script did not make'; With = @{ Description = 'SQL Server' }; Said = "*didn't make it*" }
        @{ What = 'in a group'; With = @{ Description = 'Kerberos identity of the event collector wec.example.com'; MemberOf = @('CN=Backup') }; Said = '*the group CN=Backup*' }
    ) {
        $ad.Account = Get-Made $With
        { & $script:Identity -CollectorFqdn 'wec.example.com' -AccountName 'svc-wec' -KeytabPath $script:File -SkipPreflight -Confirm:$false } | Should -Throw $Said
        $ad.Calls | Should -BeNullOrEmpty
    }

    It 'never shows the key ktpass prints' {
        $ad.Account = Get-Made @{ Description = 'Kerberos identity of the event collector wec.example.com' }
        # ktpass's own line for the key, from a run that fails after it.
        Set-Item -Path 'function:ktpass.exe' -Value { "keylength 32 (0x$('ab' * 32))"; 'Failed to set the password'; cmd.exe /c 'exit 1' }
        $problem = $null
        try { & $script:Identity -CollectorFqdn 'wec.example.com' -AccountName 'svc-wec' -KeytabPath $script:File -SkipPreflight -Confirm:$false }
        catch { $problem = $_.Exception.Message }
        $problem | Should -BeLike 'ktpass exited 1*(key)*Failed to set the password*'
        $problem | Should -Not -Match 'abab'
    }

    It 'takes a password file on this computer''s disks alone' {
        { & $script:Identity -CollectorFqdn 'wec.example.com' -PasswordFile "\\localhost\C$\Windows\Temp\$([guid]::NewGuid()).txt" -Confirm:$false } | Should -Throw '*on another computer*'
        $ad.Calls | Should -BeNullOrEmpty
    }

    It 'writes no password to a disk that keeps no permissions' {
        $image = Join-Path $TestDrive 'fat.vhd'
        $mount = Join-Path $TestDrive 'fat'
        New-Item -ItemType Directory -Path $mount | Out-Null
        $steps = Join-Path $TestDrive 'attach.txt'
        Set-Content -LiteralPath $steps -Value "create vdisk file=`"$image`" maximum=64 type=fixed", 'attach vdisk', 'create partition primary', 'format fs=fat32 quick', "assign mount=`"$mount`""
        $said = & diskpart.exe /s $steps
        try {
            $LASTEXITCODE | Should -Be 0 -Because ($said -join "`n")
            $file = Join-Path $mount 'wec.txt'
            { Write-SecretFile -Path $file -Text ('a' * 64) } | Should -Throw
            Test-Path -LiteralPath $file | Should -BeFalse
        }
        finally {
            Set-Content -LiteralPath $steps -Value "select vdisk file=`"$image`"", 'detach vdisk'
            & diskpart.exe /s $steps | Out-Null
        }
    }

    It 'warns where the collector''s name is a computer in the domain' {
        Set-Item -Path 'function:Get-ADObject' -Value { if ("$args" -like '*host/wec.example.com*') { [pscustomobject]@{ sAMAccountName = 'WEC$'; DistinguishedName = 'CN=WEC,DC=example,DC=com' } } }
        & $script:Identity -CollectorFqdn 'wec.example.com' -PasswordFile $script:File -Confirm:$false -WarningVariable said -WarningAction SilentlyContinue | Out-Null
        $said | Should -BeLike '*CN=WEC,DC=example,DC=com*remoting*'
    }

    It 'passes a sound account, and changes nothing' {
        $ad.Account = Get-Made
        $ad.Quota = 0
        Set-Item -Path 'function:Resolve-DnsName' -Value { [pscustomobject]@{ Type = 'A' } }
        # klist's labels are in the host's language.
        Set-Item -Path 'function:klist.exe' -Value { "A ticket to http/wec.example.com has been retrieved successfully.`n#0>`tClient: admin @ EXAMPLE.COM`n`tServer: krbtgt/EXAMPLE.COM @ EXAMPLE.COM`n`tTyp: RC4`n#1>`tClient: admin @ EXAMPLE.COM`n`tServer: http/wec.example.com @ EXAMPLE.COM`n`tTyp: AES-256-CTS-HMAC-SHA1-96" }
        $result = & $script:Identity -Check -CollectorFqdn 'wec.example.com' -AccountName 'svc-wec'
        @($result | Where-Object { $_.Result -ne 'Pass' }) | Should -BeNullOrEmpty -Because ($result | Out-String -Width 250)
        $ad.Calls | Should -BeNullOrEmpty
    }

    It 'says the old password can go in <Minutes> minutes where tickets last <Life>' -ForEach @(
        @{ Life = 'as long as Windows'' default'; Policy = "[System Access]`nMinimumPasswordAge = 1"; Minutes = 605 }
        @{ Life = 'two hours'; Policy = "[Kerberos Policy]`nMaxTicketAge = 10`nMaxServiceAge = 120"; Minutes = 125 }
    ) {
        $ad.Account = Get-Made
        $ad.Controllers = 'dc1.example.com', 'dc2.example.com'
        $ad.Policy = $Policy
        $earliest = (Get-Date).AddMinutes($Minutes)
        $check = & $script:Identity -Check -CollectorFqdn 'wec.example.com' -AccountName 'svc-wec' | Where-Object { $_.Check -eq 'Password copies' }
        $check.Result | Should -Be 'Pass'
        $check.Detail | Should -BeLike 'The same on 2 domain controllers*'
        $given = [datetime]::ParseExact([regex]::Match($check.Detail, 'can go at (\S+ \S+),').Groups[1].Value, 'yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)
        # It shows whole minutes.
        ($given - $earliest).TotalMinutes | Should -BeGreaterThan -1
        ($given - $earliest).TotalMinutes | Should -BeLessThan 5
    }

    It 'keeps the old password while a domain controller <What>' -ForEach @(
        @{ What = 'has it'; Set = 'Behind'; Said = '*dc2.example.com not on the newest password*' }
        @{ What = 'does not answer'; Set = 'Down'; Said = "*dc2.example.com (The server is not operational)*" }
        @{ What = 'gives tickets that never expire'; Set = 'Policy'; Said = '*until every host has restarted*' }
    ) {
        $ad.Account = Get-Made
        $ad.Controllers = 'dc1.example.com', 'dc2.example.com'
        $ad[$Set] = if ($Set -eq 'Policy') { "[Kerberos Policy]`nMaxServiceAge = 0" } else { 'dc2.example.com' }
        $check = & $script:Identity -Check -CollectorFqdn 'wec.example.com' -AccountName 'svc-wec' | Where-Object { $_.Check -eq 'Password copies' }
        $check.Result | Should -Be 'Warn'
        $check.Detail | Should -BeLike $Said
        $check.Detail | Should -Not -Match 'can go at'
    }

    It 'finds <What>' -ForEach @(
        @{ What = 'a weaker encryption type'; With = @{ 'msDS-SupportedEncryptionTypes' = 24 }; Check = 'Encryption'; Expected = 'Fail' }
        @{ What = 'a disabled account'; With = @{ Enabled = $false }; Check = 'Account'; Expected = 'Fail' }
        @{ What = 'a name that is missing'; With = @{ servicePrincipalName = @() }; Check = 'Name http/wec.example.com'; Expected = 'Fail' }
        @{ What = 'a userPrincipalName'; With = @{ userPrincipalName = 'a@example.com' }; Check = 'Salt'; Expected = 'Warn' }
        @{ What = 'a rename since the password was set'; With = @{ sAMAccountName = 'Svc-Wec' }; Check = 'Salt'; Expected = 'Warn' }
        @{ What = 'another service on the account'; With = @{ servicePrincipalName = @('http/wec.example.com', 'MSSQLSvc/db1') }; Check = 'Other names'; Expected = 'Warn' }
        @{ What = 'a group it does not need'; With = @{ MemberOf = @('CN=Domain Admins') }; Check = 'Rights'; Expected = 'Warn' }
        @{ What = 'a domain any user can join computers to'; With = @{}; Check = 'Computer accounts'; Expected = 'Warn' }
        @{ What = 'a ticket with another encryption type'; With = @{}; Check = 'Ticket http/wec.example.com'; Expected = 'Fail' }
    ) {
        $ad.Account = Get-Made $With
        Set-Item -Path 'function:Resolve-DnsName' -Value { [pscustomobject]@{ Type = 'A' } }
        Set-Item -Path 'function:klist.exe' -Value { "#0>`tServer: http/wec.example.com @ EXAMPLE.COM`n`tRC4" }
        $result = & $script:Identity -Check -CollectorFqdn 'wec.example.com' -AccountName 'svc-wec'
        ($result | Where-Object { $_.Check -eq $Check }).Result | Should -Be $Expected -Because ($result | Out-String -Width 250)
    }

    It 'deletes the account it made' {
        $ad.Account = Get-Made
        (& $script:Identity -Remove -CollectorFqdn 'wec.example.com' -AccountName 'svc-wec' -Confirm:$false).Action | Should -Be 'Removed'
        $ad.Calls | Should -Be 'Remove-ADUser'
    }

    It 'keeps an account that has <What>' -ForEach @(
        @{ What = 'another name'; With = @{ servicePrincipalName = @('http/wec.example.com', 'http/other.example.com') } }
        @{ What = 'a group'; With = @{ MemberOf = @('CN=Backup') } }
        @{ What = 'delegation'; With = @{ TrustedForDelegation = $true } }
        @{ What = 'no mark of ours'; With = @{ Description = 'Kerberos identity of the event collector' } }
    ) {
        $ad.Account = Get-Made $With
        { & $script:Identity -Remove -CollectorFqdn 'wec.example.com' -AccountName 'svc-wec' -Confirm:$false } | Should -Throw
        $ad.Calls | Should -BeNullOrEmpty
    }
}

Describe 'Test-HyperiWefFlow' {
    It 'warns on event 101 with the words of the event, and restores the pilot' {
        # Stand-ins for a pilot whose newest forwarding event is a 101, with no waiting.
        Set-Item -Path 'function:Get-WinEvent' -Value { [pscustomobject]@{ TimeCreated = (Get-Date).AddMinutes(1); Id = 101; Message = 'The subscription hyperi-wef is created' } }
        Set-Item -Path 'function:Start-Sleep' -Value {}
        $results = @(& (Join-Path $script:Wef 'Test-HyperiWefFlow.ps1') -PilotHost localhost -SubscriptionManager 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60' -SkipCollectorCheck -Confirm:$false)
        $connects = $results | Where-Object { $_.Step -eq 'Pilot connects' }
        $connects.Result | Should -Be 'Warn' -Because ($results | Out-String -Width 250)
        $connects.Detail | Should -BeLike '*Event 101: The subscription hyperi-wef is created'
        $written = ($results | Where-Object { $_.Step -eq 'Marker' }).Detail -replace '\A.*?: '
        $written | Should -BeLike 'HyperI WEF flow test *'
        ($results | Where-Object { $_.Step -eq 'Collector' }).Detail | Should -BeLike "*Search for '$written' wherever the collector stores events."
        ($results | Where-Object { $_.Step -eq 'Restore pilot' }).Result | Should -Be 'Pass'
    }

    It 'plans the flow test without changing the pilot under -WhatIf' {
        $results = @(& (Join-Path $script:Wef 'Test-HyperiWefFlow.ps1') -PilotHost localhost -SubscriptionManager 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60' -WhatIf)
        ($results | Where-Object { $_.Step -eq 'Reach pilot' }).Result | Should -Be 'Pass'
        ($results | Where-Object { $_.Step -eq 'Plan' }).Detail | Should -Match 'wec.example.com'
        Test-Path -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager' | Should -BeFalse
    }
}
