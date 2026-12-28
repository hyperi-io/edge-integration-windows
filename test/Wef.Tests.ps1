<#
Builds the WEF setup window without showing it, checks it matches the scripts it runs, and
runs the setup scripts. Run elevated on a disposable host: it turns on registry auditing, adds
audit entries to the Run keys, starts the collector service and changes the WinRM URL ACLs.
#>
#Requires -RunAsAdministrator

BeforeAll {
    $script:Wef = Join-Path $PSScriptRoot '..\wef'

    function Copy-NoisyWef {
        # A copy of wef/ with two noise rules in place of the shared ones, and what the scripts read beside it.
        param([string]$To)
        New-Item -ItemType Directory -Path (Join-Path $To 'shared') -Force | Out-Null
        Copy-Item -LiteralPath $script:Wef -Destination (Join-Path $To 'wef') -Recurse
        Copy-Item -LiteralPath (Join-Path $script:Wef '..\shared\pin.json') -Destination (Join-Path $To 'shared')
        foreach ($file in Get-ChildItem -Path (Join-Path $To 'wef\hyperi-wef-*.xml')) {
            $text = [IO.File]::ReadAllText($file.FullName) -replace '<!-- noise [a-z0-9-]+ -->\s*<Suppress [^>]*>[^<]*</Suppress>'
            if ($file.Name -eq 'hyperi-wef-medium.xml') {
                $drops = foreach ($rule in @{ Id = 'win-one'; Event = 9001 }, @{ Id = 'win-two'; Event = 9002 }) { "<!-- noise $($rule.Id) -->`n    <Suppress Path=`"Security`">*[System[(EventID=$($rule.Event))]]</Suppress>`n  " }
                $text = [regex]::new('(?=</Query>)').Replace($text, ($drops -join '  '), 1)
            }
            [IO.File]::WriteAllText($file.FullName, $text)
        }
        return Join-Path $To 'wef'
    }

    function Get-Drop {
        # The noise rules in a query's text, by what they filter and by their names, which have to agree.
        param([string]$Query)
        $ids = @{ 9001 = 'win-one'; 9002 = 'win-two' }
        $filtered = @([regex]::Matches($Query, '<Suppress [^>]*>[^<]*EventID=(900[12])\)') | ForEach-Object { $ids[[int]$_.Groups[1].Value] })
        $named = @([regex]::Matches($Query, '<!-- noise (\S+) -->') | ForEach-Object { $_.Groups[1].Value })
        $named -join ',' | Should -Be ($filtered -join ',')
        return $filtered -join ','
    }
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
        @{ Script = 'New-HyperiHubIdentity.ps1' }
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

    It 'fails HTTPS without an IssuerCA thumbprint' {
        $result = & $script:Checker -Stage Preflight -SubscriptionManager 'Server=https://hub.example.com:5986/wsman/SubscriptionManager/WEC,Refresh=60'
        ($result | Where-Object { $_.Check -eq 'Subscription manager' }).Result | Should -Be 'Fail'
    }

    It 'only warns about the GroupPolicy module when no GPO is made' {
        $result = & $script:Checker -Stage Preflight -HubFqdn 'hub.example.com'
        ($result | Where-Object { $_.Check -eq 'GroupPolicy module' }).Result | Should -BeIn 'Pass', 'Warn'
    }

    It 'passes the audit policy file' {
        $result = & $script:Checker -Stage Preflight
        ($result | Where-Object { $_.Check -eq 'Audit policy file' }).Result | Should -Be 'Pass'
    }

    It 'fails a subscription whose query Windows cannot read' {
        $logged = { param($Id, $Name, $Code) [pscustomobject]@{ Id = $Id; TimeCreated = Get-Date; Message = "The subscription $Name can not be created. The error code is $Code."; Properties = @([pscustomobject]@{ Value = $Name }) } }
        # Newest first, as the log is read.
        $log = @((& $logged 102 'broken' 15001), (& $logged 100 'broken' 0), (& $logged 102 'no-log' 15007), (& $logged 100 'mended' 0), (& $logged 102 'mended' 15001), (& $logged 101 'partly' 0), (& $logged 102 'partly' 15001))
        Set-Item -Path 'function:Get-WinEvent' -Value { $log }.GetNewClosure()
        $result = @(& $script:Checker -Stage Host | Where-Object { $_.Check -like 'Subscription *' })
        $result.Check | Should -Be 'Subscription broken'
        $result.Result | Should -Be 'Fail'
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

    Context 'with noise rules' {
        BeforeAll {
            $script:Noisy = Copy-NoisyWef -To (Join-Path $TestDrive 'noisy')
            function Get-Noise {
                param([hashtable]$Asked)
                $folder = Join-Path $TestDrive ([guid]::NewGuid())
                & (Join-Path $script:Noisy 'Install-HyperiWecServer.ps1') @Asked -SubscriptionPath $folder 3>$null | Out-Null
                Get-Drop -Query (@(Get-ChildItem -LiteralPath $folder -Filter *.xml | ForEach-Object { [IO.File]::ReadAllText($_.FullName) }) -join "`n")
            }
            # The two noise rules aside.
            $script:Own = @(([xml](Get-Content -LiteralPath (Join-Path $script:Noisy 'hyperi-wef-medium.xml') -Raw)).SelectNodes('//Suppress')).Count - 2
        }

        It 'filters <Want> <When>' -ForEach @(
            @{ When = 'unasked'; Asked = @{}; Want = 'win-one', 'win-two' }
            @{ When = 'with one left out'; Asked = @{ NoiseFilterExcept = 'win-one' }; Want = @('win-two') }
            @{ When = 'with both left out in one text'; Asked = @{ NoiseFilterExcept = 'win-one, win-two' }; Want = @() }
            @{ When = 'with a name it does not have'; Asked = @{ NoiseFilterExcept = 'win-three' }; Want = 'win-one', 'win-two' }
            @{ When = 'switched off'; Asked = @{ NoiseFilter = 'Off' }; Want = @() }
        ) {
            Get-Noise $Asked | Should -Be ($Want -join ',')
        }

        It 'keeps the suppressions that are part of a query when it is off' {
            $folder = Join-Path $TestDrive 'off'
            & (Join-Path $script:Noisy 'Install-HyperiWecServer.ps1') -NoiseFilter Off -DeliveryMode Normal -SubscriptionPath $folder | Out-Null
            (Get-Written -Folder $folder -Id 'hyperi-wef').Query.SelectNodes('//Suppress').Count | Should -Be $script:Own
        }

        It 'warns about a noise rule it does not have' {
            $said = & (Join-Path $script:Noisy 'Install-HyperiWecServer.ps1') -NoiseFilterExcept 'win-three' -SubscriptionPath (Join-Path $TestDrive 'unknown') 3>&1 | Where-Object { $_ -is [Management.Automation.WarningRecord] }
            "$said" | Should -BeLike '*win-three*'
        }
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
        $GpoStandIn = @{ Made = @{}; Object = $null; Shared = $false; Logs = @() }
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
            'Get-ADObject'             = { $GpoStandIn.Object }
            'Set-GPRegistryValue'      = {}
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

    It 'makes no GPO for <What>' -ForEach @(
        @{ What = 'a profile name it does not have'; Given = @{ TlsCheck = $true; TlsProfileName = 'cnsa-2' }; Said = 'No built-in profile is named cnsa-2*' }
        @{ What = 'a profile that is not a JSON object'; Given = @{ TlsCheck = $true }; Text = '[1]'; Said = "*can't be used: it is not a JSON object" }
        @{ What = 'a profile that is not JSON'; Given = @{ TlsCheck = $true }; Text = '{'; Said = "*can't be used: it is not a JSON object" }
        @{ What = 'a profile with no version'; Given = @{ TlsCheck = $true }; Text = '{"schema":1,"name":"ours"}'; Said = "*can't be used: the profile is not valid" }
        @{ What = 'a profile with a name nothing knows'; Given = @{ TlsCheck = $true }; Text = '{"schema":1,"name":"ours","version":"1","groups":{"allow":["x25519x"]}}'; Said = '*x25519x is not a known name' }
        @{ What = 'a profile without -TlsCheck'; Given = @{ SubscriptionManager = 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60'; SkipPreflight = $true; TlsProfileName = 'cnsa2' }; Said = '*need -TlsCheck*' }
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

    It 'filters noise as asked, and keeps the choice on a run that does not name it' {
        $noisy = Copy-NoisyWef -To (Join-Path $TestDrive 'collector')
        $said = {
            param([hashtable]$Asked)
            $steps = @(& (Join-Path $noisy 'Install-HyperiWecServer.ps1') @Asked -Confirm:$false 3>$null)
            # A subscription for a domain's computers can't start on a runner with no domain.
            $steps | Where-Object { $_.Step -eq 'Connect or configure' } | ForEach-Object { "$($_.Step): $($_.Action)" } | Should -BeNullOrEmpty
            ($steps | Where-Object { $_.Step -eq 'Noise filter' }).Action
            $runs = Get-Drop -Query (@(& wecutil.exe es | Where-Object { $_ -like 'hyperi-wef*' } | ForEach-Object { & wecutil.exe gs $_ /f:xml }) -join "`n")
            $check = & (Join-Path $noisy 'Test-HyperiWefSetup.ps1') -Stage Collector | Where-Object { $_.Check -eq 'Event rules' }
            $check.Detail | Should -BeLike "*noise: $(if ($runs) { $runs -replace ',', ', ' } else { 'nothing' })."
            $runs
        }
        try {
            (& $said @{ NoiseFilter = 'On'; NoiseFilterExcept = @() })[1] | Should -Be 'win-one,win-two'
            & $said @{ NoiseFilter = 'Off'; NoiseFilterExcept = 'win-one' } | Should -Be 'Set to Off, without win-one', ''
            & $said @{} | Should -Be 'Unchanged, Off, without win-one', ''
            & $said @{ NoiseFilter = 'On' } | Should -Be 'Set to On, without win-one', 'win-two'
            & $said @{ NoiseFilterExcept = @() } | Should -Be 'Set to On', 'win-one,win-two'
        }
        finally { & (Join-Path $script:Wef 'Install-HyperiWecServer.ps1') -NoiseFilter On -NoiseFilterExcept @() -Confirm:$false | Out-Null }
    }

    It 'changes no saved setting under -WhatIf' {
        $saved = { $key = Get-Item -LiteralPath 'HKLM:\SOFTWARE\HyperI\Wec'; try { ($key.GetValueNames() | Sort-Object | ForEach-Object { "$_=$($key.GetValue($_))" }) -join '; ' } finally { $key.Dispose() } }
        $before = & $saved
        $before | Should -Match 'NoiseFilter=On.*Rules='
        $steps = & (Join-Path $script:Wef 'Install-HyperiWecServer.ps1') -NoiseFilter Off -WhatIf
        ($steps | Where-Object { $_.Step -eq 'Noise filter' }).Action | Should -Be 'Would Set to Off'
        & $saved | Should -Be $before
    }

    It 'sets up and checks a collector over WinRM' {
        $noisy = Copy-NoisyWef -To (Join-Path $TestDrive 'remote')
        # A local administrator has no administrator rights over WinRM without it.
        New-ItemProperty -LiteralPath $script:Policy -Name LocalAccountTokenFilterPolicy -Value 1 -Force | Out-Null
        try {
            $steps = @(& (Join-Path $noisy 'Install-HyperiWecServer.ps1') -ComputerName localhost -NoiseFilterExcept win-one -Confirm:$false)
            $steps | Where-Object { $_.Step -eq 'Connect or configure' } | ForEach-Object { $_.Action } | Should -BeNullOrEmpty
            ($steps | Where-Object { $_.Step -eq 'Noise filter' }).Action | Should -Be 'Set to On, without win-one'
            $checks = @(& (Join-Path $noisy 'Test-HyperiWefSetup.ps1') -Stage Collector -ComputerName localhost)
            $checks.Server | Sort-Object -Unique | Should -Be $env:COMPUTERNAME
            $rules = $checks | Where-Object { $_.Check -eq 'Event rules' }
            $rules.Result | Should -Be 'Pass'
            $rules.Detail | Should -BeLike '*noise: win-two.'
        }
        finally {
            Remove-ItemProperty -LiteralPath $script:Policy -Name LocalAccountTokenFilterPolicy
            & (Join-Path $script:Wef 'Install-HyperiWecServer.ps1') -NoiseFilterExcept @() -Confirm:$false | Out-Null
        }
    }

    It 'warns about a subscription wecutil cannot read' {
        Set-Item -Path 'function:wecutil.exe' -Value {
            if ($args[0] -eq 'gs') { & cmd.exe /c exit 5 } else { & "$env:SystemRoot\System32\wecutil.exe" @args }
        }
        try { $check = & (Join-Path $script:Wef 'Test-HyperiWefSetup.ps1') -Stage Collector | Where-Object { $_.Check -eq 'Event rules' } }
        finally { Remove-Item -Path 'function:wecutil.exe' }
        $check.Result | Should -Be 'Warn'
        $check.Detail | Should -BeLike "wecutil can't read hyperi-wef*"
    }

    It 'names the rules its subscriptions were made from' {
        $pin = Get-Content -LiteralPath (Join-Path $script:Wef '..\shared\pin.json') -Raw | ConvertFrom-Json
        $check = & (Join-Path $script:Wef 'Test-HyperiWefSetup.ps1') -Stage Collector | Where-Object { $_.Check -eq 'Event rules' }
        $check.Result | Should -Be 'Pass'
        $files = 'hyperi-wef-medium.xml', 'hyperi-wef-overlay-dc.xml' | ForEach-Object { Get-Content -LiteralPath (Join-Path $script:Wef $_) -Raw }
        $noise = [regex]::Matches($files -join "`n", '<!-- noise (\S+) -->') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique
        $noise | Should -Not -BeNullOrEmpty
        $check.Detail | Should -BeLike "*$($pin.version)*noise: $($noise -join ', ')."
    }

    It 'names no rules after a run in which a subscription failed' {
        $installer = Join-Path $script:Wef 'Install-HyperiWecServer.ps1'
        $check = { (& (Join-Path $script:Wef 'Test-HyperiWefSetup.ps1') -Stage Collector | Where-Object { $_.Check -eq 'Event rules' }).Result }
        try {
            # wecutil saves a subscription for a group it can't read, but not one of an unknown type.
            $broken = Join-Path (Copy-NoisyWef -To (Join-Path $TestDrive 'broken')) 'Install-HyperiWecServer.ps1'
            $script = [IO.File]::ReadAllText($broken)
            $script | Should -Match '<SubscriptionType>SourceInitiated<'
            [IO.File]::WriteAllText($broken, $script.Replace('<SubscriptionType>SourceInitiated<', '<SubscriptionType>Unknown<'))
            $steps = & $broken -Confirm:$false
            ($steps | Where-Object { $_.Step -eq 'Subscription hyperi-wef' }).Action | Should -BeLike 'Failed*'
            & $check | Should -Be 'Warn'
        }
        finally { & $installer -Confirm:$false | Out-Null }
        & $check | Should -Be 'Pass'
    }

    It 'passes a subscription only while it is active' {
        $checks = @(& (Join-Path $script:Wef 'Test-HyperiWefSetup.ps1') -Stage Collector | Where-Object { $_.Check -like 'Subscription hyperi-wef*' })
        $checks | Should -Not -BeNullOrEmpty
        foreach ($check in $checks) {
            $active = @(& wecutil.exe gr ($check.Check -replace '^Subscription ') 2>$null) -match 'RunTimeStatus: Active'
            $check.Result | Should -Be $(if ($active) { 'Pass' } else { 'Fail' })
        }
    }
}

Describe 'Every query as a subscription' {
    BeforeAll {
        $script:Logs = @(Get-WinEvent -ListLog * -ErrorAction SilentlyContinue).LogName
        function Open-Query {
            param([Xml.XmlElement]$Query)
            # A log this Windows doesn't have gets another's name, so its filter is still read.
            foreach ($node in $Query.SelectNodes('Select | Suppress')) { if ($script:Logs -notcontains $node.Path) { $node.SetAttribute('Path', 'Application') } }
            $asked = [Diagnostics.Eventing.Reader.EventLogQuery]::new([NullString]::Value, 'LogName', "<QueryList>$($Query.OuterXml)</QueryList>")
            $watcher = [Diagnostics.Eventing.Reader.EventLogWatcher]::new($asked)
            try { $watcher.Enabled = $true } finally { $watcher.Dispose() }
        }
    }

    It 'opens each one in <_>' -ForEach @(Get-ChildItem -Path (Join-Path $PSScriptRoot '..\wef\hyperi-wef-*.xml') | ForEach-Object { $_.Name }) {
        $queries = @(([xml](Get-Content -LiteralPath (Join-Path $script:Wef $_) -Raw)).QueryList.Query)
        $queries | Should -Not -BeNullOrEmpty
        $rejected = foreach ($query in $queries) {
            try { Open-Query $query }
            catch {
                # A Defender platform update takes its log away for about a second.
                Start-Sleep -Seconds 5
                try { Open-Query $query } catch { "$($query.Id): $($_.Exception.GetBaseException().Message)" }
            }
        }
        $rejected | Should -BeNullOrEmpty
    }

    It 'sees Windows reject <What>' -ForEach @(
        @{ What = 'a filter it cannot read'; Filter = '*[System[(EventID=)]]' }
        @{ What = 'a filter with too many ids'; Filter = "*[System[($((1..24 | ForEach-Object { "EventID=$_" }) -join ' or '))]]" }
    ) {
        $query = ([xml]"<Query Id=`"0`" Path=`"System`"><Select Path=`"System`">$Filter</Select></Query>").DocumentElement
        { Open-Query $query } | Should -Throw
    }
}

Describe 'Firewall noise rule' {
    It 'leaves out a block of every protocol by the account it names, and nothing else' {
        $service = 'S-1-5-80-3088073201-1464728630-1879813800-1107566885-823218052'
        $query = ([xml](Get-Content -LiteralPath (Join-Path $script:Wef 'hyperi-wef-medium.xml') -Raw)).SelectSingleNode("//Query[Select[contains(., 'EventID=2097')]]").OuterXml
        # A Windows version logs one of the two for a new rule.
        $query | Should -BeLike "*<Suppress *(EventID=2004 or EventID=2097)*$service*"
        $tag = "hyperi-$([guid]::NewGuid().ToString('N'))"
        $read = {
            param([string]$Asked)
            @(Get-WinEvent -FilterXml "<QueryList>$Asked</QueryList>" -ErrorAction SilentlyContinue | Where-Object { $_.Id -in 2004, 2097 } | ForEach-Object { [regex]::Match($_.ToXml(), "$tag-(\w+)").Groups[1].Value } | Where-Object { $_ } | Sort-Object -Unique) -join ','
        }
        try {
            foreach ($rule in @{ As = 'block'; Action = 'Block'; Protocol = 'Any' }, @{ As = 'tcp'; Action = 'Block'; Protocol = 'TCP' }, @{ As = 'allow'; Action = 'Allow'; Protocol = 'Any' }) {
                New-NetFirewallRule -Name "$tag-$($rule.As)" -DisplayName "$tag-$($rule.As)" -Action $rule.Action -Protocol $rule.Protocol -RemoteAddress 192.0.2.1 | Out-Null
            }
            $deadline = (Get-Date).AddSeconds(30)
            do {
                Start-Sleep -Milliseconds 500
                $kept = & $read $query
            } until ($kept -eq 'allow,block,tcp' -or (Get-Date) -gt $deadline)
            $kept | Should -Be 'allow,block,tcp' -Because 'an administrator made them'

            # The service adds its own rules only when an app is installed, so the account here stands in for it.
            $made = Get-WinEvent -LogName 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall' | Where-Object { $_.Id -in 2004, 2097 -and $_.ToXml() -like "*$tag-block*" } | Select-Object -First 1
            $account = [regex]::Match($made.ToXml(), "Name=['`"]ModifyingUser['`"]>([^<]+)<").Groups[1].Value
            $account | Should -Match '^S-1-'
            & $read $query.Replace($service, $account) | Should -Be 'allow,tcp'
        }
        finally { Remove-NetFirewallRule -Name "$tag-*" }
    }
}

Describe 'Channel access for WEF' {
    It 'lets Event Log Readers read every log a level selects, bar those the GPO opens' {
        $paths = ([xml](Get-Content -LiteralPath (Join-Path $script:Wef 'hyperi-wef-high.xml') -Raw)).SelectNodes('//Select/@Path').Value | Sort-Object -Unique
        # Sysmon.Tests.ps1 checks Sysmon's log, which goes when Sysmon does.
        $paths = $paths | Where-Object { $_ -ne 'Microsoft-Windows-Sysmon/Operational' }
        # A Defender platform update takes its log away for about a second.
        for ($try = 0; $try -lt 30; $try++) {
            $logs = @(Get-WinEvent -ListLog $paths -ErrorAction SilentlyContinue)
            if ($logs.Count -eq @($paths).Count) { break }
            Start-Sleep -Seconds 1
        }
        $paths | Where-Object { $_ -notin $logs.LogName } | Should -BeNullOrEmpty -Because 'Windows has every log these levels name'
        $closed = $logs | Where-Object { $_.SecurityDescriptor -notmatch '\(A;[^;]*;0x[0-9a-f]*[13579bdf];[^;]*;[^;]*;(ER|S-1-5-32-573)\)' }
        $opened = [regex]::Matches((Get-Content -LiteralPath (Join-Path $script:Wef 'New-HyperiWefGpo.ps1') -Raw), "(?m)^    '([^']+)' += 'O:BAG.*\(A;;0x[0-9a-f]*[13579bdf];;;S-1-5-32-573\)").ForEach({ $_.Groups[1].Value })
        $closed | Where-Object { $_.LogName -notin $opened } | ForEach-Object { "$($_.LogName) $($_.SecurityDescriptor)" } | Should -BeNullOrEmpty
    }
}

Describe 'Audit policy' {
    It 'names each subcategory by its GUID' {
        $known = @{}
        & auditpol.exe /list /subcategory:* /v /r | ConvertFrom-Csv | ForEach-Object {
            $values = @($_.PSObject.Properties.Value)
            $known["$($values[1])".Trim()] = "$($values[0])".Trim()
        }
        $rows = Import-Csv -LiteralPath (Join-Path $script:Wef 'hyperi-windows-audit-policy.csv')
        foreach ($row in $rows) { "Audit $($known[$row.'Subcategory GUID'])" | Should -Be $row.Subcategory }
    }

    It 'turns on the event a new scheduled task writes, and the low level selects it' {
        $rows = Import-Csv -LiteralPath (Join-Path $script:Wef 'hyperi-windows-audit-policy.csv')
        $row = $rows | Where-Object { $_.Subcategory -eq 'Audit Other Object Access Events' }
        $guid = $row.'Subcategory GUID'
        $success = if ($row.'Inclusion Setting' -match 'Success') { 'enable' } else { 'disable' }
        $select = ([xml](Get-Content -LiteralPath (Join-Path $script:Wef 'hyperi-wef-low.xml') -Raw)).SelectNodes("//Select[contains(., 'EventID=4698')]").InnerText
        $before = Join-Path $TestDrive 'audit.csv'
        & auditpol.exe /backup "/file:$before" | Out-Null
        & auditpol.exe /set "/subcategory:$guid" "/success:$success" | Out-Null
        $name = "hyperi-$([guid]::NewGuid().ToString('N'))"
        try {
            & schtasks.exe /create /tn $name /tr 'cmd.exe /c exit' /sc once /st 00:00 /sd 01/01/2040 | Out-Null
            $LASTEXITCODE | Should -Be 0
            $deadline = (Get-Date).AddSeconds(30)
            do {
                Start-Sleep -Milliseconds 500
                $found = @(Get-WinEvent -LogName Security -FilterXPath $select -ErrorAction SilentlyContinue | Where-Object { $_.Id -eq 4698 -and $_.Message -like "*$name*" })
            } until ($found.Count -or (Get-Date) -gt $deadline)
            $found.Count | Should -Be 1
        }
        finally {
            & schtasks.exe /delete /tn $name /f | Out-Null
            & auditpol.exe /restore "/file:$before" | Out-Null
        }
    }
}

Describe 'New-HyperiHubIdentity' {
    # Stand-ins for the ActiveDirectory module: a first run, where the account doesn't exist yet.
    BeforeAll {
        function global:Get-ADDomain { [pscustomobject]@{ PDCEmulator = 'dc1.example.com'; DNSRoot = 'example.com'; DistinguishedName = 'DC=example,DC=com'; NetBIOSName = 'EXAMPLE' } }
        function global:Get-ADObject { }
        function global:Get-ADUser { }
        function global:New-ADUser { throw 'New-ADUser ran under -WhatIf' }
        function global:Set-ADUser { throw 'Set-ADUser ran under -WhatIf' }
    }

    AfterAll {
        foreach ($name in 'Get-ADDomain', 'Get-ADObject', 'Get-ADUser', 'New-ADUser', 'Set-ADUser') { Remove-Item -Path "Function:\global:$name" }
    }

    It 'previews a first run under -WhatIf and changes nothing' {
        $keytab = Join-Path $TestDrive 'hosts-wec.keytab'
        $result = & (Join-Path $script:Wef 'New-HyperiHubIdentity.ps1') -HubFqdn 'Hub.Example.com' -KeytabPath $keytab -SkipPreflight -WhatIf
        $result.Principal | Should -Be 'host/hub.example.com@EXAMPLE.COM'
        $result.Spns | Should -Be 'host/hub.example.com', 'http/hub.example.com'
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
        }.GetNewClosure()
        $keytab = Join-Path $TestDrive 'hosts-wec.keytab'
        try { & (Join-Path $script:Wef 'New-HyperiHubIdentity.ps1') -HubFqdn 'hub.example.com' -KeytabPath $keytab -SkipPreflight -Confirm:$false | Out-Null }
        finally { Remove-Item -Path 'Function:\global:ktpass.exe' }
        Test-Path -LiteralPath $keytab | Should -BeTrue
        $asked['Keytab'] | Should -Be 'AES256-SHA1'
        $asked['Account'] | Should -Be 'AES256'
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
        ($results | Where-Object { $_.Step -eq 'Restore pilot' }).Result | Should -Be 'Pass'
    }

    It 'plans the flow test without changing the pilot under -WhatIf' {
        $results = @(& (Join-Path $script:Wef 'Test-HyperiWefFlow.ps1') -PilotHost localhost -SubscriptionManager 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60' -WhatIf)
        ($results | Where-Object { $_.Step -eq 'Reach pilot' }).Result | Should -Be 'Pass'
        ($results | Where-Object { $_.Step -eq 'Plan' }).Detail | Should -Match 'wec.example.com'
        Test-Path -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager' | Should -BeFalse
    }
}
