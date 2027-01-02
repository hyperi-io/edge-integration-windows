<#
Builds the WEF setup window without showing it, checks it matches the scripts it runs, and
runs the setup scripts. Run elevated on a disposable host: it turns on registry auditing, adds
audit entries to the Run keys, starts the collector service, changes the WinRM URL ACLs, trusts a
test certificate and attaches a virtual disk.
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
                if ($content.VerticalScroll.Visible) { "$($page.Text) needs $($fields.Height) of $($content.ClientSize.Height)" }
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

    # A control says it is hidden until its window shows.
    It 'builds an HTTPS value for <What>' -Tag 'Desktop' -ForEach @(
        @{ What = 'client certificates'; Ca = "Example Issuing CA  $('A1' * 20)"; Rest = ",IssuerCA=$('A1' * 20)" }
        @{ What = 'Kerberos, where no CA is given'; Ca = ''; Rest = '' }
    ) {
        $script:Form.Show()
        try {
            $script:Form.Controls.Find('Linux', $true)[0].Checked = $true
            $tabs = $script:Form.Controls | Where-Object { $_ -is [Windows.Forms.TabControl] }
            $page = $tabs.TabPages | Where-Object { $_.Text -eq 'Group policy' }
            $tabs.SelectedTab = $page
            [Windows.Forms.Application]::DoEvents()
            $page.Controls.Find('Fqdn', $true)[0].Text = 'wec.example.com'
            $page.Controls.Find('Https', $true)[0].Checked = $true
            $page.Controls.Find('IssuerCA', $true)[0].Text = $Ca
            $page.Controls.Find('Sets', $true)[0].Text | Should -Be "Server=https://wec.example.com:5986/wsman/SubscriptionManager/WEC,Refresh=60$Rest"
        }
        finally { $script:Form.Hide() }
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

    It 'leaves the collector''s account for the check to find' {
        $tab = @($script:Form.Tag) | Where-Object { $_.Script -eq 'Test-HyperiWefSetup.ps1' }
        ($tab.Fields | Where-Object { $_.Name -eq 'AccountName' }).ContainsKey('Default') | Should -BeFalse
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

    It 'reads the SPNs of <What>' -ForEach @(
        @{ What = 'a Windows collector, which has host/ alone'; Owners = @{ 'host/localhost' = 'WEC$' }; Expected = 'Pass Pass' }
        @{ What = 'the default account'; Owners = @{ 'host/localhost' = 'hyperi-wec'; 'http/localhost' = 'hyperi-wec' }; Expected = 'Pass Pass' }
        @{ What = 'an account of another name'; Owners = @{ 'host/localhost' = 'svc-wec'; 'http/localhost' = 'svc-wec' }; Expected = 'Warn Warn' }
        @{ What = 'an account that is not the one given'; Owners = @{ 'host/localhost' = 'svc-wec'; 'http/localhost' = 'svc-wec' }; Given = @{ AccountName = 'svc-other' }; Expected = 'Fail Fail' }
        @{ What = 'two accounts with one name'; Owners = @{ 'host/localhost' = 'hyperi-wec'; 'http/localhost' = 'hyperi-wec', 'other' }; Expected = 'Pass Fail' }
        @{ What = 'a collector with no account'; Owners = @{}; Expected = 'Warn Warn' }
        @{ What = 'a Linux computer in the domain'; Owners = @{ 'host/localhost' = 'WEC$' }; System = 'pc-linux-gnu'; Expected = 'Warn Warn' }
        @{ What = 'an account in another domain too'; Owners = @{ 'host/localhost' = 'hyperi-wec'; 'http/localhost' = 'hyperi-wec' }; Elsewhere = 'http/localhost'; Expected = 'Pass Fail' }
        @{ What = 'a collector on HTTPS with Kerberos'; Value = 'Server=https://localhost:5986/wsman/SubscriptionManager/WEC'; Owners = @{ 'http/localhost' = 'hyperi-wec' }; Expected = 'Pass' }
        @{ What = 'a collector on HTTPS with client certificates'; Value = "Server=https://localhost:5986/wsman/SubscriptionManager/WEC,IssuerCA=$('0' * 40)"; Owners = @{}; Expected = '' }
    ) {
        Set-Item -Path 'function:Get-Module' -Value { [pscustomobject]@{ Name = 'found' } }
        Set-Item -Path 'function:Get-ADDomain' -Value { [pscustomobject]@{ DNSRoot = 'example.com'; PDCEmulator = 'dc1.example.com' } }
        Set-Item -Path 'function:Get-ADDomainController' -Value { [pscustomobject]@{ HostName = 'dc1.example.com' } }
        if (-not $System) { $System = 'Windows Server 2025 Standard' }
        if (-not $Elsewhere) { $Elsewhere = '' }
        Set-Item -Path 'function:Get-ADObject' -Value {
            param($LDAPFilter, $Properties, $Server, $SearchBase)
            $spn = $LDAPFilter -replace '\A\(servicePrincipalName=|\)\z'
            foreach ($name in @($Owners[$spn] | Where-Object { $_ })) { [pscustomobject]@{ sAMAccountName = $name; DistinguishedName = "CN=$name"; operatingSystem = $(if ($Properties -contains 'operatingSystem') { $System }) } }
            if ($spn -eq $Elsewhere -and $Server -eq 'dc1.example.com:3268' -and $SearchBase -eq '') { [pscustomobject]@{ sAMAccountName = 'hyperi-wec'; DistinguishedName = 'CN=hyperi-wec,DC=child'; operatingSystem = $null } }
        }.GetNewClosure()
        if (-not $Given) { $Given = @{} }
        if (-not $Value) { $Value = 'Server=http://localhost:5985/wsman/SubscriptionManager/WEC' }
        $result = & $script:Checker -Stage Preflight -SubscriptionManager $Value @Given
        @($result | Where-Object { $_.Check -eq 'Collector SPN' } | ForEach-Object { $_.Result }) -join ' ' | Should -Be $Expected -Because ($result | Out-String -Width 250)
    }

    It 'warns where no global catalog answers' {
        Set-Item -Path 'function:Get-Module' -Value { [pscustomobject]@{ Name = 'found' } }
        Set-Item -Path 'function:Get-ADDomain' -Value { [pscustomobject]@{ DNSRoot = 'example.com'; PDCEmulator = 'dc1.example.com' } }
        Set-Item -Path 'function:Get-ADDomainController' -Value { throw 'No global catalog' }
        $result = & $script:Checker -Stage Preflight -SubscriptionManager 'Server=http://localhost:5985/wsman/SubscriptionManager/WEC'
        ($result | Where-Object { $_.Check -eq 'Collector SPN' }).Detail | Should -BeLike '*No global catalog'
        $result.Check | Should -Contain 'Audit policy file'
    }

    It 'passes the audit policy file' {
        $result = & $script:Checker -Stage Preflight
        ($result | Where-Object { $_.Check -eq 'Audit policy file' }).Result | Should -Be 'Pass', 'Pass', 'Pass'
    }

    It 'fails an audit policy row whose number and words differ' {
        $folder = Copy-NoisyWef -To (Join-Path $TestDrive 'audit')
        $file = Join-Path $folder 'hyperi-windows-audit-policy-compliance.csv'
        $rows = [IO.File]::ReadAllText($file)
        [IO.File]::WriteAllText($file, (New-Object regex 'Success and Failure,,3').Replace($rows, 'Success and Failure,,1', 1))
        $result = & (Join-Path $folder 'Test-HyperiWefSetup.ps1') -Stage Preflight | Where-Object { $_.Check -eq 'Audit policy file' }
        $result.Result | Should -Be 'Pass', 'Fail', 'Pass'
        $result[1].Detail | Should -Be '1 malformed rows in hyperi-windows-audit-policy-compliance.csv'
    }

    It 'reports <What> on the collector''s certificate' -ForEach @(
        @{ What = 'a warning where this computer does not trust it'; Subject = 'localhost'; From = -30; Days = 90; Protocol = 'Tls12'; Expected = 'Warn'; Said = '*ECDSA P-384, 89 days left*' }
        @{ What = 'the same from a collector on TLS 1.3 alone'; Subject = 'localhost'; From = -30; Days = 90; Protocol = 'Tls13'; Expected = 'Warn'; Said = '*ECDSA P-384, 89 days left*' }
        @{ What = 'a failure where it names another server'; Subject = 'other.example.com'; From = -30; Days = 90; Protocol = 'Tls12'; Expected = 'Fail'; Said = "*isn't for localhost*" }
        @{ What = 'a failure where it has expired'; Subject = 'localhost'; From = -30; Days = -1; Protocol = 'Tls12'; Expected = 'Fail'; Said = '*expired*' }
        @{ What = 'a failure where it is not valid yet'; Subject = 'localhost'; From = 10; Days = 90; Protocol = 'Tls12'; Expected = 'Fail'; Said = "*isn't valid until*" }
        @{ What = 'a pass where this computer trusts it'; Subject = 'localhost'; From = -30; Days = 90; Protocol = 'Tls12'; Trusted = $true; Expected = 'Pass'; Said = '*89 days left' }
        @{ What = 'a warning in its last month'; Subject = 'localhost'; From = -30; Days = 10; Protocol = 'Tls12'; Rsa = $true; Trusted = $true; Expected = 'Warn'; Said = '*RSA 2048, 9 days left. Renew it.' }
    ) {
        $key = if ($Rsa) { @{ KeyAlgorithm = 'RSA'; KeyLength = 2048 } } else { @{ KeyAlgorithm = 'ECDSA_nistP384'; CurveExport = 'CurveName' } }
        # Two hours short, so a clock change doesn't add a day.
        $made = New-SelfSignedCertificate -DnsName $Subject -CertStoreLocation Cert:\LocalMachine\My @key -NotBefore (Get-Date).AddDays($From) -NotAfter (Get-Date).AddDays($Days).AddHours(-2)
        $trust = New-Object Security.Cryptography.X509Certificates.X509Store('Root', 'LocalMachine')
        $public = New-Object Security.Cryptography.X509Certificates.X509Certificate2(, $made.RawData)
        $trust.Open('ReadWrite')
        if ($Trusted) { $trust.Add($public) }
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
                try { $tls.AuthenticateAsServer($certificate, $false, [Security.Authentication.SslProtocols]$using:Protocol, $false) }
                catch { Write-Verbose "$_" }
                finally { $tls.Dispose(); $client.Dispose() }
            }
        }
        try {
            $port = $null
            for ($i = 0; $i -lt 180 -and -not $port; $i++) { Start-Sleep -Milliseconds 500; $port = Receive-Job -Job $server | Select-Object -First 1 }
            $result = & $script:Checker -Stage Preflight -SubscriptionManager "Server=https://localhost:$port/wsman/SubscriptionManager/WEC,Refresh=60,IssuerCA=$('0' * 40)"
            $check = $result | Where-Object { $_.Check -eq 'Collector certificate' }
            $check.Result | Should -Be $Expected -Because ($result | Out-String -Width 250)
            $check.Detail | Should -BeLike $Said
        }
        finally {
            Remove-Job -Job $server -Force
            Remove-Item -LiteralPath $made.PSPath -DeleteKey -Force
            if ($Trusted) { $trust.Remove($public) }
            $trust.Dispose()
        }
    }

    It 'gives a <Expected> for a server that shows no certificate <When>' -ForEach @(
        @{ When = 'and may want one from the host'; Rest = ",IssuerCA=$('0' * 40)"; Expected = 'Warn' }
        @{ When = 'where hosts use Kerberos'; Rest = ''; Expected = 'Fail' }
    ) {
        $listener = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0)
        $listener.Start()
        try { $result = & $script:Checker -Stage Preflight -SubscriptionManager "Server=https://localhost:$($listener.LocalEndpoint.Port)/wsman/SubscriptionManager/WEC,Refresh=60$Rest" }
        finally { $listener.Stop() }
        ($result | Where-Object { $_.Check -eq 'Collector certificate' }).Result | Should -Be $Expected
    }

    It 'fails two collectors given as one value' {
        $one = 'Server=http://a.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60'
        $result = & $script:Checker -Stage Preflight -SubscriptionManager "$one,$one"
        ($result | Where-Object { $_.Check -eq 'Subscription manager' }).Result | Should -Be 'Fail'
    }

    It 'reads the collector''s address from the first field of events 104 and 105' {
        $provider = (Get-WinEvent -ListLog 'Microsoft-Windows-Forwarding/Operational').OwningProviderName
        $events = (Get-WinEvent -ListProvider $provider).Events | Where-Object { $_.Id -in 104, 105, 107 -and $_.Description }
        $shown = ($events | ForEach-Object { "$($_.Id): $($_.Description)" }) -join "`n"
        @($events.Id | Sort-Object -Unique) | Should -Be 104, 105, 107
        foreach ($described in @($events | Where-Object { $_.Id -ne 107 })) { $described.Description | Should -Match 'address %1\b' -Because $shown }
    }

    It 'reads the subscription from the first field of events 100 to 103' {
        $provider = (Get-WinEvent -ListLog 'Microsoft-Windows-Forwarding/Operational').OwningProviderName
        $events = (Get-WinEvent -ListProvider $provider).Events | Where-Object { $_.Id -in 100, 101, 102, 103 -and $_.Description }
        # An id can have more than one version. Windows writes the ones that have text.
        @($events.Id | Sort-Object -Unique) | Should -Be 100, 101, 102, 103
        foreach ($described in $events) { $described.Description | Should -Match 'subscription %1\b' -Because "$($described.Id): $($described.Template)" }
    }

    It 'says what to do for each subscription as it stands' {
        $now = Get-Date
        $logged = { param($Id, $Name, $Seconds, $Record = 0) [pscustomobject]@{ Id = $Id; RecordId = $Record; TimeCreated = $now.AddSeconds(-$Seconds); Message = "event $Id for $Name"; Properties = @([pscustomobject]@{ Value = $Name }) } }
        $log = [Collections.Generic.List[object]]@((& $logged 100 'hyperi-wef' 1), (& $logged 101 'hyperi-wef-urgent' 2), (& $logged 102 'hyperi-wef-tls-check' 3), (& $logged 104 'http://a' 5), (& $logged 105 'http://b' 6), (& $logged 104 'http://b' 7), (& $logged 107 'none' 8), (& $logged 103 'hyperi-wef-old' 9 2), (& $logged 100 'hyperi-wef-old' 9 1), (& $logged 104 'http://new.example.com' 1))
        Set-Item -Path 'function:Get-WinEvent' -Value {
            $asked = $args[[array]::IndexOf($args, '-FilterHashtable') + 1]
            if ($asked.LogName -eq 'Microsoft-Windows-Forwarding/Operational') { $log | Where-Object { $_.Id -in $asked.Id } }
        }.GetNewClosure()
        $policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager'
        $issuer = ",IssuerCA=$('0' * 40)"
        New-Item -Path $policy -Force | Out-Null
        try {
            New-ItemProperty -LiteralPath $policy -Name 1 -Value 'Server=http://a:5985/wsman/SubscriptionManager/WEC,Refresh=60' | Out-Null
            $alone = @(& $script:Checker -Stage Host)
            New-ItemProperty -LiteralPath $policy -Name 2 -Value "Server=https://b:5986/wsman/SubscriptionManager/WEC,Refresh=60$issuer" | Out-Null
            $two = @(& $script:Checker -Stage Host)
            New-ItemProperty -LiteralPath $policy -Name 3 -Value "Server=https://new:5986/wsman/SubscriptionManager/WEC,Refresh=60$issuer" | Out-Null
            $result = @(& $script:Checker -Stage Host)
            $log.Clear()
            $log.AddRange(@((& $logged 104 'http://a' 1), (& $logged 107 'none' 2), (& $logged 102 'hyperi-wef' 3)))
            Remove-ItemProperty -LiteralPath $policy -Name 1, 2
            $moved = @(& $script:Checker -Stage Host)
            $log.Clear()
            $log.Add((& $logged 101 'hyperi-wef' 1))
            $quiet = @(& $script:Checker -Stage Host)
        }
        finally { Remove-Item -LiteralPath $policy -Force }
        ($alone | Where-Object { $_.Check -eq 'Forwarding' }).Detail | Should -BeLike 'Reached a at *' -Because 'the policy does not name b'
        ($moved | Where-Object { $_.Check -eq 'Forwarding' }).Result | Should -Be 'Fail' -Because 'the policy names new alone, and the log has a'
        ($moved | Where-Object { $_.Check -eq 'Client certificate' }).Result | Should -Be 'Fail' -Because 'the event 104 after it was another collector''s'
        $made = $quiet | Where-Object { $_.Check -eq 'Forwarding' }
        "$($made.Result) $($made.Detail)" | Should -BeLike 'Pass Created a subscription of new at *' -Because 'Windows can leave the event 104 out'
        $alone.Check | Should -Not -Contain 'Client certificate' -Because 'the policy names no CA'
        ($alone | Where-Object { $_.Check -eq 'Subscription hyperi-wef' }).Detail | Should -Not -BeLike '*which one*'
        ($result | Where-Object { $_.Check -eq 'Subscription hyperi-wef' }).Detail | Should -BeLike '*which one*'
        ($result | Where-Object { $_.Check -eq 'Subscription hyperi-wef' }).Result | Should -Be 'Pass'
        $urgent = $result | Where-Object { $_.Check -eq 'Subscription hyperi-wef-urgent' }
        $urgent.Result | Should -Be 'Warn'
        $urgent.Detail | Should -BeLike '*restart*'
        $tls = $result | Where-Object { $_.Check -eq 'Subscription hyperi-wef-tls-check' }
        $tls.Result | Should -Be 'Warn'
        $tls.Detail | Should -BeLike '*event 102 for hyperi-wef-tls-check'
        $forwarding = @($result | Where-Object { $_.Check -eq 'Forwarding' })
        $forwarding.Count | Should -Be 3 -Because 'each collector has a line'
        ($forwarding | Where-Object { $_.Detail -like 'Reached a at *' }).Result | Should -Be 'Pass'
        ($forwarding | Where-Object { $_.Detail -like 'The policy names new, *' }).Result | Should -Be 'Warn'
        ($forwarding | Where-Object { $_.Detail -like "Couldn't reach b at *event 105 for http://b" }).Result | Should -Be 'Warn' -Because 'the subscription since can be its own'
        ($two | Where-Object { $_.Check -eq 'Client certificate' }).Result | Should -Be 'Warn' -Because 'the host reached b after it'
        $certificate = $result | Where-Object { $_.Check -eq 'Client certificate' }
        $certificate.Result | Should -Be 'Warn' -Because 'the host reached b after it, and it may be about new'
        $certificate.Detail | Should -BeLike "*hasn't reached new since."
        $result.Check | Should -Not -Contain 'Subscription hyperi-wef-old' -Because 'the host has left it'
    }

    It 'reports <Expected> for one collector after <What>' -ForEach @(
        @{ What = 'a subscription alone'; Log = @(, @(100, 'hyperi-wef', 5)); Expected = 'Pass' }
        @{ What = 'one from before the restart'; Log = @(, @(100, 'hyperi-wef', 'old')); Expected = 'Warn' }
        @{ What = 'one the host has left since'; Log = @(100, 'hyperi-wef', 5), @(103, 'hyperi-wef', 4); Expected = 'Warn' }
        @{ What = 'an error before the restart and a subscription since'; Log = @(105, 'http://a', 'old'), @(101, 'hyperi-wef', 5); Expected = 'Pass' }
        @{ What = 'a contact before the restart and a subscription since'; Log = @(104, 'http://a', 'old'), @(100, 'hyperi-wef', 5); Expected = 'Pass' }
        @{ What = 'an error since its subscription'; Log = @(100, 'hyperi-wef', 5), @(105, 'http://a', 4); Expected = 'Fail' }
        @{ What = 'an error, then a subscription'; Log = @(105, 'http://a', 6), @(100, 'hyperi-wef', 5); Expected = 'Pass'; Said = '*after an error at*' }
        @{ What = 'an error, then a subscription that another collector can have made'; Log = @(104, 'http://b', 7), @(105, 'http://a', 6), @(100, 'hyperi-wef', 5); Expected = 'Warn'; Said = "*doesn't say whose*" }
        @{ What = 'an error, then a subscription of its other address'; Log = @(105, 'http://a', 6), @(100, 'hyperi-wef', 5); Second = 'Server=http://a:5985/wsman/SubscriptionManager/WEC,Refresh=60'; Expected = 'Warn'; Said = "*doesn't say whose*" }
        @{ What = 'an error over one it could not make'; Log = @(102, 'site-dns', 5), @(105, 'http://a', 4, 'Error code is 2150859263 and'); Expected = 'Fail'; Said = "*'wecutil ss site-dns /e:false'*" }
        @{ What = 'an error over two it could not make'; Log = @(102, 'site-dns', 6), @(102, 'site-web', 5), @(105, 'http://a', 4, 'Error code is 2150859263 and'); Expected = 'Fail'; Said = "*'wecutil ss <subscription> /e:false'*" }
        @{ What = 'an error, and one it could not make before the restart'; Log = @(102, 'site-dns', 'old'), @(105, 'http://a', 4, 'Error code is 2150859263 and'); Expected = 'Fail'; Said = "*'wecutil ss <subscription> /e:false'*" }
        @{ What = 'another collector''s answer since'; Log = @(100, 'hyperi-wef', 5), @(104, 'http://b', 4); Expected = 'Warn' }
        @{ What = 'another collector''s answer, then a subscription'; Log = @(104, 'http://b', 6), @(100, 'hyperi-wef', 5); Expected = 'Warn' }
        @{ What = 'a contact, and only a subscription it could not make'; Log = @(104, 'http://a', 4), @(102, 'hyperi-wef', 5); Expected = 'Pass' }
        @{ What = 'a certificate it lacked, then a subscription'; Log = @(107, 'none', 6), @(100, 'hyperi-wef', 5); Expected = 'Pass' }
    ) {
        $now = Get-Date
        $before = ($now - (Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime).TotalSeconds + 60
        $rows = @(foreach ($one in $Log) {
                $ago = if ($one[2] -eq 'old') { $before } else { $one[2] }
                [pscustomobject]@{ Id = $one[0]; RecordId = 0; TimeCreated = $now.AddSeconds(-$ago); Message = "event $($one[0]) $($one[3])"; Properties = @([pscustomobject]@{ Value = $one[1] }) }
            })
        Set-Item -Path 'function:Get-WinEvent' -Value {
            $asked = $args[[array]::IndexOf($args, '-FilterHashtable') + 1]
            if ($asked.LogName -eq 'Microsoft-Windows-Forwarding/Operational') { $rows | Where-Object { $_.Id -in $asked.Id } }
        }.GetNewClosure()
        $policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager'
        New-Item -Path $policy -Force | Out-Null
        try {
            New-ItemProperty -LiteralPath $policy -Name 1 -Value "Server=https://a:5986/wsman/SubscriptionManager/WEC,Refresh=60,IssuerCA=$('0' * 40)" | Out-Null
            if ($Second) { New-ItemProperty -LiteralPath $policy -Name 2 -Value $Second | Out-Null }
            $result = @(& $script:Checker -Stage Host)
        }
        finally { Remove-Item -LiteralPath $policy -Force }
        $forwarding = $result | Where-Object { $_.Check -eq 'Forwarding' }
        $forwarding.Result | Should -Be $Expected -Because $forwarding.Detail
        if ($Said) { $forwarding.Detail | Should -BeLike $Said }
        @($result | Where-Object { $_.Check -eq 'Subscription' }).Count | Should -Be ([int]($What -match 'has left since|could not make'))
        if ($What -like 'a certificate*') { ($result | Where-Object { $_.Check -eq 'Client certificate' }).Result | Should -Be 'Warn' }
    }

    It 'fails a subscription whose query Windows cannot read' {
        $now = Get-Date
        $logged = { param($Id, $Name, $Code, $Minutes) [pscustomobject]@{ Id = $Id; RecordId = 0; TimeCreated = $now.AddMinutes(-$Minutes); Message = "The subscription $Name can not be created. The error code is $Code."; Properties = @([pscustomobject]@{ Value = $Name }) } }
        $log = @((& $logged 102 'broken' 15001 1), (& $logged 100 'broken' 0 2), (& $logged 102 'no-log' 15007 1), (& $logged 100 'mended' 0 1), (& $logged 102 'mended' 15001 2), (& $logged 101 'partly' 0 1), (& $logged 102 'partly' 15001 2))
        Set-Item -Path 'function:Get-WinEvent' -Value {
            $asked = $args[[array]::IndexOf($args, '-FilterHashtable') + 1]
            if ($asked.LogName -eq 'Microsoft-Windows-Forwarding/Operational') { $log | Where-Object { $_.Id -in $asked.Id } }
        }.GetNewClosure()
        $result = @(& $script:Checker -Stage Host | Where-Object { $_.Check -like 'Subscription *' })
        $result.Count | Should -Be 4
        ($result | Where-Object { $_.Result -eq 'Fail' }).Check | Should -Be 'Subscription broken'
    }

    It 'warns where one collector''s event can hide another''s' {
        $now = Get-Date
        $logged = { param($Id, $Name, $Seconds, $Text) [pscustomobject]@{ Id = $Id; RecordId = 0; TimeCreated = $now.AddSeconds(-$Seconds); Message = $Text; Properties = @([pscustomobject]@{ Value = $Name }) } }
        $earlier = ($now - (Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime).TotalSeconds + 60
        $log = @((& $logged 104 'http://d:5985/wsman' $earlier 'reached'), (& $logged 103 'left' 4 'left'), (& $logged 101 'left' 5 'made'),
            (& $logged 104 'http://a:5985/wsman' 1 'reached'), (& $logged 105 'https://a:5986/wsman' 2 'not reached'), (& $logged 105 'http://b:5985/wsman' 2 'b not reached'), (& $logged 104 'https://b:5986/wsman' 3 'reached'), (& $logged 104 'http://c:5985/wsman' 3 'reached'),
            (& $logged 100 'made-last' 4 'made'), (& $logged 102 'made-last' 5 'Fehlercode 15001'), (& $logged 102 'failed-last' 4 'Fehlercode 15001'), (& $logged 100 'failed-last' 5 'made'),
            (& $logged 100 'partly' 4 'made'), (& $logged 101 'partly' 5 'made'), (& $logged 102 'failed' 4 'Fehlercode 15001'), (& $logged 100 'whole' 4 'made'), (& $logged 102 'whole' 5 'Fehlercode 5004'))
        Set-Item -Path 'function:Get-WinEvent' -Value {
            $asked = $args[[array]::IndexOf($args, '-FilterHashtable') + 1]
            if ($asked.LogName -eq 'Microsoft-Windows-Forwarding/Operational') { $log | Where-Object { $_.Id -in $asked.Id } }
        }.GetNewClosure()
        $policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager'
        New-Item -Path $policy -Force | Out-Null
        try {
            foreach ($each in @{ Name = '1'; At = 'http://a:5985' }, @{ Name = '2'; At = 'https://a:5986' }, @{ Name = '3'; At = 'http://b:5985' }, @{ Name = '4'; At = 'https://b:5986' }, @{ Name = '5'; At = 'http://c:5985' }, @{ Name = '6'; At = 'http://d:5985' }) { New-ItemProperty -LiteralPath $policy -Name $each.Name -Value "Server=$($each.At)/wsman/SubscriptionManager/WEC,Refresh=60" | Out-Null }
            $result = @(& $script:Checker -Stage Host)
        }
        finally { Remove-Item -LiteralPath $policy -Force }
        $forwarding = @($result | Where-Object { $_.Check -eq 'Forwarding' })
        $forwarding.Result | Should -Be 'Warn', 'Warn', 'Pass', 'Warn'
        $forwarding[0].Detail | Should -BeLike '*names it 2 times*not reached'
        $forwarding[1].Detail | Should -BeLike 'Reached b at *b not reached'
        $forwarding[3].Detail | Should -BeLike 'Last reached d at *'
        $made = @{}
        $result | Where-Object { $_.Check -like 'Subscription *' } | ForEach-Object { $made[$_.Check.Split(' ')[1]] = $_.Result }
        foreach ($name in 'made-last', 'failed-last', 'partly', 'left') { $made[$name] | Should -Be 'Warn' -Because $name }
        $made['failed'] | Should -Be 'Fail' -Because 'no collector''s was made'
        $made['whole'] | Should -Be 'Pass' -Because 'only this host''s missing log failed it'
    }

    It 'gives a <Expected> where Defender started <Hours> hours ago and last logged <Logged> hours ago' -ForEach @(
        @{ Hours = 48; Logged = 1; Expected = 'Pass'; Said = 'Last event at *' }
        @{ Hours = 48; Logged = 49; Expected = 'Warn'; Said = '*Restart this host.' }
        @{ Hours = 23; Logged = 24; Expected = 'Pass'; Said = 'Nothing yet since *' }
        @{ Hours = 25; Logged = 26; Expected = 'Warn'; Said = '*Restart this host.' }
        @{ Hours = 48; Logged = $null; Expected = 'Warn'; Said = '*Restart this host.' }
        @{ Hours = 48; Logged = 'unreadable'; Expected = 'Warn'; Said = "Can't read it: unreadable" }
        @{ Hours = $null; Logged = 1; Expected = $null; Said = $null }
    ) {
        $started, $last = foreach ($ago in $Hours, $Logged) { if ($ago -is [int]) { (Get-Date).AddHours(-$ago) } else { , $ago } }
        Set-Item -Path 'function:Get-WinEvent' -Value {
            $asked = $args[[array]::IndexOf($args, '-FilterHashtable') + 1]
            if ($asked.LogName -ne 'Microsoft-Windows-Windows Defender/Operational') { return }
            # What Windows says of an empty log.
            if (-not $last) { throw (New-Object Management.Automation.ErrorRecord((New-Object Exception 'None'), 'NoMatchingEventsFound', 'ObjectNotFound', $null)) }
            if ($last -is [string]) { throw $last }
            [pscustomobject]@{ TimeCreated = $last }
        }.GetNewClosure()
        Set-Item -Path 'function:Get-CimInstance' -Value {
            if ($args -notcontains 'Win32_Process') { return CimCmdlets\Get-CimInstance @args }
            if ($started -and $args -contains "Name='MsMpEng.exe'") { [pscustomobject]@{ CreationDate = $started } }
        }.GetNewClosure()
        $check = & $script:Checker -Stage Host | Where-Object { $_.Check -eq 'Defender log' }
        if (-not $Expected) { $check | Should -BeNullOrEmpty; return }
        $check.Result | Should -Be $Expected
        $check.Detail | Should -BeLike $Said
    }

    It 'reports every host check on a host with no WEF GPO' {
        $result = @(& $script:Checker -Stage Host)
        $result.Check | Should -Contain 'Forwarding'
        $result.Check | Should -Contain 'Event Log Readers'
        ($result | Where-Object { $_.Check -eq 'Forwarding' }).Result | Should -Be 'Fail'
    }
}

Describe 'What the Ansible roles run each script with' {
    It 'waits for a run whose connection was cut, until it <How>' -ForEach @(
        @{ How = 'ends'; Seconds = 8; Wrote = 'begin 8', 'end 8', 'begin 0', 'end 0' }
        @{ How = 'is killed'; Seconds = 300; Wrote = 'begin 300', 'begin 0', 'end 0' }
    ) {
        $role = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path "$role\wef", "$role\tls"
        $log = "$role.txt"
        $script = "$role\wef\Slow.ps1"
        Set-Content -LiteralPath $script -Value 'param([int]$Seconds, [string]$Log) Add-Content $Log "begin $Seconds"; Start-Sleep -Seconds $Seconds; Add-Content $Log "end $Seconds"'
        Copy-Item -LiteralPath $script -Destination "$role\tls"
        $run = Join-Path (Split-Path -Parent $PSScriptRoot) 'ansible\files\run.ps1'
        $text = "`$Ansible = [pscustomobject]@{ CheckMode = `$false; Changed = `$false; Result = `$null }; & '$run' -Path '$script' -Settings @{ Seconds = $Seconds; Log = '$log' }"
        $first = Start-Process powershell.exe "-NoProfile -ExecutionPolicy Bypass -EncodedCommand $([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($text)))" -PassThru -WindowStyle Hidden
        try {
            $deadline = (Get-Date).AddMinutes(1)
            while (-not (Get-Content -LiteralPath $log -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 100 }
            Get-Content -LiteralPath $log | Should -Be $Wrote[0] -Because 'the first one is running'
            $Ansible = [pscustomobject]@{ CheckMode = $false; Changed = $false; Result = $null }
            if ($How -eq 'is killed') { $first | Stop-Process -Force }
            # Another of the role's scripts, as they share one lock.
            & $run -Path "$role\tls\Slow.ps1" -Settings @{ Seconds = 0; Log = $log }
            $Ansible.Changed | Should -BeFalse
            Get-Content -LiteralPath $log | Should -Be $Wrote
            (Get-ChildItem -LiteralPath $role).Name | Should -Be 'tls', 'wef' -Because 'its lock goes with it'
        }
        finally { $first | Where-Object { -not $_.HasExited } | Stop-Process -Force }
    }
}

Describe 'A 32-bit PowerShell' {
    It 'changes nothing with <_>' -ForEach 'Set-HyperiFileAudit.ps1', 'Set-HyperiRunKeyAudit.ps1', 'Set-HyperiWefHost.ps1' {
        $said = & "$env:SystemRoot\SysWOW64\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -Command "try { & '$(Join-Path $script:Wef $_)' -Uninstall } catch { `$_.Exception.Message }"
        $said | Should -Be 'Run this from the 64-bit PowerShell.'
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
        $script:Audited = @{}
        foreach ($name in $script:RunKeys) {
            $script:Before[$name] = Get-KeySddl -Name $name -Section 'Access'
            $script:Audited[$name] = Get-KeySddl -Name $name -Section 'Audit'
        }
        & auditpol.exe /set /subcategory:'{0CCE921E-69AE-11D9-BED3-505054503030}' /success:enable | Out-Null
        $script:First = @(& (Join-Path $script:Wef 'Set-HyperiRunKeyAudit.ps1'))
        $script:Second = @(& (Join-Path $script:Wef 'Set-HyperiRunKeyAudit.ps1'))
    }

    It 'adds the audit entry, then leaves it alone' {
        ($script:First | Where-Object { $_.Action -eq 'Added' }).Count | Should -Be 2
        ($script:Second | Where-Object { $_.Action -eq 'Unchanged' }).Count | Should -Be 2
    }

    It 'takes its own entries away again, and nothing on a host without them' {
        $run = Join-Path $script:Wef 'Set-HyperiRunKeyAudit.ps1'
        try {
            # The registry audit setting above is on, so the audit policy stays.
            (& $run -Uninstall).Action | Should -Be 'Removed', 'Removed', 'Unchanged'
            foreach ($name in $script:RunKeys) { Get-KeySddl -Name $name -Section 'Audit' | Should -Be $script:Audited[$name] }
            (& $run -Uninstall).Action | Should -Be 'NotInstalled'
        }
        finally { & $run | Out-Null }
    }

    It 'puts back an entry of the site''s that Windows joined to its own, and leaves one changed since' {
        $run = Join-Path $script:Wef 'Set-HyperiRunKeyAudit.ps1'
        $key = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
        $site = {
            param([string]$Rights)
            $acl = Get-Acl -Path $key -Audit
            $acl.SetAuditRule((New-Object Security.AccessControl.RegistryAuditRule((New-Object Security.Principal.SecurityIdentifier('S-1-5-11')), $Rights, 'ContainerInherit', 'None', 'Success')))
            Set-Acl -Path $key -AclObject $acl
            Get-KeySddl -Name 'RunOnce' -Section 'Audit'
        }
        & $run -Uninstall | Out-Null
        try {
            $before = & $site 'SetValue'
            ((& $run) | Where-Object { $_.Key -eq 'RunOnce' }).Action | Should -Be 'Added'
            Get-KeySddl -Name 'RunOnce' -Section 'Audit' | Should -Not -Be $before
            ((& $run -Uninstall) | Where-Object { $_.Key -eq 'RunOnce' }).Action | Should -Be 'Removed'
            Get-KeySddl -Name 'RunOnce' -Section 'Audit' | Should -Be $before
            & $run | Out-Null
            $wider = & $site 'SetValue, CreateSubKey, Delete'
            ((& $run -Uninstall) | Where-Object { $_.Key -eq 'RunOnce' }).Action | Should -Be 'Forgotten'
            Get-KeySddl -Name 'RunOnce' -Section 'Audit' | Should -Be $wider
        }
        finally {
            $acl = Get-Acl -Path $key -Audit
            $acl.PurgeAuditRules((New-Object Security.Principal.SecurityIdentifier('S-1-5-11')))
            Set-Acl -Path $key -AclObject $acl
            & $run | Out-Null
        }
    }

    It 'has a host audit what Windows ships with, once nothing is audited' {
        $run = Join-Path $script:Wef 'Set-HyperiRunKeyAudit.ps1'
        $saved = Join-Path $TestDrive 'audit.csv'
        $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
        $was = (Get-Item -LiteralPath $lsa).GetValue('SCENoApplyLegacyAuditPolicy')
        & auditpol.exe /backup "/file:$saved" | Out-Null
        try {
            & auditpol.exe /clear /y | Out-Null
            Set-ItemProperty -LiteralPath $lsa -Name SCENoApplyLegacyAuditPolicy -Value 1 -Type DWord
            # The second of its two settings fails.
            $halt = {
                & auditpol.exe /clear /y | Out-Null
                New-Item -Path 'HKLM:\SOFTWARE\HyperI\AuditPolicy' -Force | Out-Null
                Set-Item -Path 'function:auditpol.exe' -Value {
                    if ($args[0] -eq '/set' -and $args[2] -eq '/success:enable' -and $args[3] -eq '/failure:enable') { & cmd.exe /c exit 87 } else { & "$env:SystemRoot\System32\auditpol.exe" @args }
                }
                try { { & $run -Uninstall } | Should -Throw 'auditpol.exe /set exited 87*' }
                finally { Remove-Item -Path 'function:auditpol.exe' }
                (Get-Item -LiteralPath 'HKLM:\SOFTWARE\HyperI\AuditPolicy').GetValue('Restoring') | Should -Be 1
            }
            $policy = { (& $run -Uninstall | Where-Object { $_.Key -eq 'Audit policy' }).Action }
            # Somebody audits something else since, and then one of these for failures too.
            foreach ($since in @('{0CCE9223-69AE-11D9-BED3-505054503030}', '/success:enable'), @('{0CCE9216-69AE-11D9-BED3-505054503030}', '/failure:enable')) {
                . $halt
                & auditpol.exe /set "/subcategory:$($since[0])" $since[1] | Out-Null
                $set = { & auditpol.exe /get /category:* /r }
                $kept = & $set
                & $policy | Should -Be 'Unchanged' -Because "$since"
                & $set | Should -Be $kept
            }
            # Nobody does, and the next run finishes it.
            . $halt
            & $policy | Should -Be 'Restored'
            $now = @{}
            & auditpol.exe /get /category:* /r | Where-Object { $_ } | ConvertFrom-Csv | Where-Object { $_.'Inclusion Setting' -ne 'No Auditing' } | ForEach-Object { $now[$_.Subcategory] = $_.'Inclusion Setting' }
            $server = (Get-CimInstance -ClassName Win32_OperatingSystem).ProductType -ne 1
            $now.Count | Should -Be $(if ($server) { 17 } else { 12 })
            foreach ($name in 'Logon', 'System Integrity', 'Other System Events', 'Network Policy Server') { $now[$name] | Should -Be 'Success and Failure' -Because $name }
            foreach ($name in 'Logoff', 'Special Logon', 'Account Lockout', 'User Account Management', 'Security Group Management', 'Security State Change', 'Audit Policy Change', 'Authentication Policy Change') { $now[$name] | Should -Be 'Success' -Because $name }
            (Get-Item -LiteralPath $lsa).GetValue('SCENoApplyLegacyAuditPolicy') | Should -BeNullOrEmpty
            # A host whose policy went before its first restart has that policy's own mark alone.
            & auditpol.exe /clear /y | Out-Null
            (& $run -Uninstall).Action | Should -Be 'NotInstalled'
            New-Item -Path 'HKLM:\SOFTWARE\HyperI\AuditPolicy' -Force | New-ItemProperty -Name Applied -Value 1 -PropertyType DWord | Out-Null
            (& $run -Uninstall).Action | Should -Be 'Restored'
            Test-Path -LiteralPath 'HKLM:\SOFTWARE\HyperI\AuditPolicy' | Should -BeFalse
        }
        finally {
            & auditpol.exe /restore "/file:$saved" | Out-Null
            if ($null -eq $was) { Remove-ItemProperty -LiteralPath $lsa -Name SCENoApplyLegacyAuditPolicy -ErrorAction SilentlyContinue }
            else { Set-ItemProperty -LiteralPath $lsa -Name SCENoApplyLegacyAuditPolicy -Value $was -Type DWord }
            & $run | Out-Null
        }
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
            # 1000 is the installer's own, in a list that doesn't read System.
            [pscustomobject]@{ Root = $root; Ids = @($query.QueryList.Query | ForEach-Object { $_.Id } | Where-Object { $_ -ne '1000' }); Query = $query }
        }
    }

    It 'has every host read one log of each subscription, whatever its role' {
        $folder = Join-Path $TestDrive 'readable'
        & $script:Installer -Profiles low, tls-check -ProfileGroups 'iis=S-1-5-21-1-2-3-1', 'file=S-1-5-21-1-2-3-3', 'mssql=S-1-5-21-1-2-3-7' -SubscriptionPath $folder | Out-Null
        $written = @(Get-ChildItem -LiteralPath $folder -Filter *.xml | ForEach-Object { Get-Written -Folder $folder -Id $_.BaseName })
        $written.Count | Should -BeGreaterThan 5
        foreach ($one in $written) { @($one.Query.SelectNodes("//Select[@Path='System']")).Count | Should -BeGreaterThan 0 -Because $one.Root.SubscriptionId }
        $extra = @($written | ForEach-Object { $_.Query.SelectNodes("//Query[@Id='1000']") } | ForEach-Object { $_.OuterXml } | Select-Object -Unique)
        $extra | Should -Not -BeNullOrEmpty
        foreach ($one in $extra) {
            # An error for the query itself would read as no event found.
            Get-WinEvent -FilterXml "<QueryList>$one</QueryList>" -ErrorAction SilentlyContinue -ErrorVariable said | Should -BeNullOrEmpty
            $said[0].FullyQualifiedErrorId | Should -BeLike 'NoMatchingEventsFound*'
        }
    }

    It 'splits the <Level> level into an urgent and a bulk subscription' -ForEach @(
        @{ Level = 'low'; File = 'hyperi-wef-low.xml'; Name = 'hyperi-wef' }
        @{ Level = 'medium'; File = 'hyperi-wef-medium.xml'; Name = 'hyperi-wef' }
        @{ Level = 'high'; File = 'hyperi-wef-high.xml'; Name = 'hyperi-wef' }
    ) {
        $folder = Join-Path $TestDrive "split-$Level"
        & $script:Installer -Profiles $Level -SubscriptionPath $folder | Out-Null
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
        (Get-ChildItem -LiteralPath $folder -Filter *.xml).BaseName | Sort-Object | Should -Be 'hyperi-wef', 'hyperi-wef-ad-ds', 'hyperi-wef-dns-server'
        $written = Get-Written -Folder $folder -Id 'hyperi-wef'
        [xml]$source = Get-Content -LiteralPath (Join-Path $script:Wef 'hyperi-wef-medium.xml') -Raw
        $written.Ids.Count | Should -Be @($source.QueryList.Query).Count
        $written.Root.ConfigurationMode | Should -Be $Mode
        $written.Root.ContentFormat | Should -Be 'Events'
    }

    It 'sends each query once, to every group whose list has it: <Case>' -ForEach @(
        @{ Case = 'nothing named'; Asked = @{}; Sent = @{ 'ad-ds' = 'DD'; 'dns-server' = 'DD' }; Level = 'medium' }
        @{ Case = 'services and a level'; Level = 'low'; Asked = @{ Profiles = 'low,tls-check,developer'; ProfileGroups = 'iis=S-1-5-21-1-2-3-1', 'sshd=S-1-5-21-1-2-3-2', 'file=S-1-5-21-1-2-3-3', 'high=S-1-5-21-1-2-3-4', 'no-sysmon=S-1-5-21-1-2-3-5', 'dns-server=S-1-5-21-1-2-3-6', 'mssql=S-1-5-21-1-2-3-7' }
            Sent = @{ 'tls-check' = 'DC', 'DD'; developer = 'DC', 'DD'; 'ad-ds' = 'DD'; 'dns-server' = 'DD', 'S-1-5-21-1-2-3-6'; iis = 'S-1-5-21-1-2-3-1'; sshd = 'S-1-5-21-1-2-3-2'; 'file-server' = 'S-1-5-21-1-2-3-3'; high = 'S-1-5-21-1-2-3-4'; 'no-sysmon-low' = 'S-1-5-21-1-2-3-5'; 'no-sysmon-high' = 'S-1-5-21-1-2-3-5'; mssql = 'S-1-5-21-1-2-3-7' } }
        @{ Case = 'the highest level for every host'; Level = 'high'; Asked = @{ Profiles = 'high', 'low'; ProfileGroups = 'file=S-1-5-21-1-2-3-3'; LeaveOut = 'dns' }
            Sent = @{ 'ad-ds' = 'DD'; 'file-server' = 'S-1-5-21-1-2-3-3' } }
    ) {
        $folder = Join-Path $TestDrive ([guid]::NewGuid())
        & $script:Installer @Asked -SubscriptionPath $folder | Out-Null
        $want = @{}
        foreach ($list in $Sent.Keys) {
            [xml]$source = Get-Content -LiteralPath (Join-Path $script:Wef "hyperi-wef-$list.xml") -Raw
            foreach ($query in @($source.QueryList.Query)) { $want[$query.Id] = @($want[$query.Id]) + $Sent[$list] | Where-Object { $_ } | Sort-Object -Unique }
        }
        [xml]$base = Get-Content -LiteralPath (Join-Path $script:Wef "hyperi-wef-$Level.xml") -Raw
        foreach ($query in $base.QueryList.Query) { $want[$query.Id] = 'DC', 'DD' }
        $got = @{}
        foreach ($file in Get-ChildItem -LiteralPath $folder -Filter *.xml) {
            $written = Get-Written -Folder $folder -Id $file.BaseName
            $open = @([regex]::Matches($written.Root.AllowedSourceDomainComputers, 'GA;;;([^)]+)\)') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
            # The TLS check's first results are in its log before a host can join, and no other list sends old events.
            $written.Root.ReadExistingEvents | Should -Be "$($file.BaseName -like 'hyperi-wef-tls-check*')".ToLowerInvariant()
            foreach ($id in $written.Ids) { $got.ContainsKey($id) | Should -BeFalse -Because "query $id is in two subscriptions"; $got[$id] = $open }
        }
        foreach ($id in $want.Keys) { "$id $($got[$id])" | Should -Be "$id $($want[$id])" }
        $got.Count | Should -Be $want.Count
    }

    It 'sends script blocks from <Who> with -ScriptBlocks <Setting>' -ForEach @(
        @{ Who = 'every host'; Setting = 'true'; Asked = @{ Profiles = 'low'; ProfileGroups = 'sshd=S-1-5-21-1-2-3-2' }; Open = 'DC DD S-1-5-21-1-2-3-2' }
        @{ Who = 'no host'; Setting = 'false'; Asked = @{ Profiles = 'high'; ProfileGroups = 'sshd=S-1-5-21-1-2-3-2' }; Open = '' }
    ) {
        $folder = Join-Path $TestDrive ([guid]::NewGuid())
        & $script:Installer @Asked -ScriptBlocks $Setting -SubscriptionPath $folder | Out-Null
        [xml]$source = Get-Content -LiteralPath (Join-Path $script:Wef 'hyperi-wef-script-blocks.xml') -Raw
        $found = @(Get-ChildItem -LiteralPath $folder -Filter *.xml | ForEach-Object { Get-Written -Folder $folder -Id $_.BaseName } | Where-Object { $_.Ids -contains $source.QueryList.Query.Id })
        $found.Count | Should -Be ([int]($Setting -eq 'true'))
        $who = @($found | ForEach-Object { [regex]::Matches($_.Root.AllowedSourceDomainComputers, 'GA;;;([^)]+)\)') } | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
        "$who" | Should -Be $Open
    }

    It 'writes the same subscriptions for the same profiles in any order' {
        $texts = foreach ($asked in @{ Profiles = 'medium', 'tls-check'; ProfileGroups = 'iis=S-1-5-21-1-2-3-1', 'iis=S-1-5-21-1-2-3-9', 'sshd=S-1-5-21-1-2-3-2', 'high=S-1-5-21-1-2-3-4' }, @{ Profiles = 'tls-check', 'low', 'medium'; ProfileGroups = 'high=S-1-5-21-1-2-3-4', 'sshd=S-1-5-21-1-2-3-2', 'iis=S-1-5-21-1-2-3-9', 'iis=S-1-5-21-1-2-3-1' }) {
            $folder = Join-Path $TestDrive ([guid]::NewGuid())
            & $script:Installer @asked -SubscriptionPath $folder | Out-Null
            @(Get-ChildItem -LiteralPath $folder -Filter *.xml | Sort-Object Name | ForEach-Object { "$($_.Name)`n$([IO.File]::ReadAllText($_.FullName))" }) -join "`n"
        }
        $texts[0] | Should -Be $texts[1]
    }

    It 'stops on <Asked.Values>' -ForEach @(
        @{ Asked = @{ Profiles = 'webs' }; Said = 'webs is no profile*' }
        @{ Asked = @{ ProfileGroups = 'webs=S-1-5-21-1-2-3-1' }; Said = 'webs is no profile*' }
        @{ Asked = @{ ProfileGroups = 'web' }; Said = '-ProfileGroups takes profile=group*' }
        @{ Asked = @{ Profiles = 'medium,web' }; Said = 'web reads logs only its own servers have*' }
        @{ Asked = @{ LeaveOut = 'medium' }; Said = '-LeaveOut takes no level*' }
        @{ Asked = @{ Uninstall = $true }; Said = '-SubscriptionPath writes files and changes no collector*' }
    ) {
        { & $script:Installer @Asked -SubscriptionPath (Join-Path $TestDrive 'never') } | Should -Throw $Said
    }

    It 'says which profile has nothing to forward' {
        $said = & $script:Installer -Profiles medium, connections -SubscriptionPath (Join-Path $TestDrive 'nothing') 3>&1 | Where-Object { $_ -is [Management.Automation.WarningRecord] }
        "$said" | Should -Be 'connections has no events to forward here, so it is skipped.'
    }

    It 'writes to a relative folder from where PowerShell is' {
        Push-Location -LiteralPath $TestDrive
        try { & $script:Installer -SubscriptionPath '.\relative' | Out-Null }
        finally { Pop-Location }
        Test-Path -LiteralPath (Join-Path $TestDrive 'relative\hyperi-wef.xml') | Should -BeTrue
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
            @{ When = 'switched off'; Asked = @{ NoiseFilter = 'false' }; Want = @() }
        ) {
            Get-Noise $Asked | Should -Be ($Want -join ',')
        }

        It 'keeps the suppressions that are part of a query when it is off' {
            $folder = Join-Path $TestDrive 'off'
            & (Join-Path $script:Noisy 'Install-HyperiWecServer.ps1') -NoiseFilter false -DeliveryMode Normal -SubscriptionPath $folder | Out-Null
            (Get-Written -Folder $folder -Id 'hyperi-wef').Query.SelectNodes('//Suppress').Count | Should -Be $script:Own
        }

        It 'warns about a noise rule it does not have' {
            $said = & (Join-Path $script:Noisy 'Install-HyperiWecServer.ps1') -NoiseFilterExcept 'win-three' -SubscriptionPath (Join-Path $TestDrive 'unknown') 3>&1 | Where-Object { $_ -is [Management.Automation.WarningRecord] }
            "$said" | Should -BeLike '*win-three*'
        }
    }
}

Describe 'Set-HyperiFileAudit' {
    BeforeAll {
        $script:AuditScript = Join-Path $script:Wef 'Set-HyperiFileAudit.ps1'
        $script:Notes = 'HKLM:\SOFTWARE\HyperI\FileAudit'
        $script:Copy = "$env:ProgramFiles\HyperI\FileAudit"
        $script:Entry = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-21-1-2-3-4242'
        $script:Saved = Join-Path $TestDrive 'audit-before.csv'
        & auditpol.exe /backup "/file:$script:Saved" | Out-Null
        & auditpol.exe /set /subcategory:'{0CCE921D-69AE-11D9-BED3-505054503030}' /success:enable | Out-Null
        function Get-AuditEntry {
            # Each entry of a file's audit list, one line each.
            param([string]$Path)
            (Get-Acl -LiteralPath $Path -Audit).GetAuditRules($true, $true, [Security.Principal.SecurityIdentifier]) | ForEach-Object { "$($_.IdentityReference) $([int]$_.FileSystemRights) $($_.AuditFlags)" } | Sort-Object
        }
        function Add-SiteEntry {
            param([string]$Path, [string]$Rights, [string]$Sid = 'S-1-1-0')
            $site = Get-Acl -LiteralPath $Path -Audit
            $site.AddAuditRule((New-Object Security.AccessControl.FileSystemAuditRule((New-Object Security.Principal.SecurityIdentifier($Sid)), $Rights, 'Success')))
            Set-Acl -LiteralPath $Path -AclObject $site
        }
        function Get-Done {
            # What a run did with this person's files, by the end of each path.
            param([object[]]$Output)
            $done = @{}
            $Output | Where-Object { $_ -and $_.Step -like "$script:Person\*" } | ForEach-Object { $done[$_.Step.Substring($script:Person.Length + 1)] = $_.Action }
            $done
        }
        # By number, as Windows has two names for the right to read.
        $script:Ours = 'S-1-1-0 1 Success'
        $script:Booked = @{ TaskPath = '\HyperI\'; TaskName = 'FileAudit' }
    }

    BeforeEach {
        # A person of its own for each test, whose folder nothing else reads.
        $folder = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $script:Person = "$folder\person"
        $script:Else = "$folder\elsewhere"
        foreach ($path in "$script:Person\.aws\credentials", "$script:Person\.npmrc", "$script:Else\config.json") {
            New-Item -ItemType File -Path $path -Value 'a login' -Force | Out-Null
        }
        New-Item -Path $script:Entry -Force | Out-Null
        New-ItemProperty -LiteralPath $script:Entry -Name ProfileImagePath -Value $script:Person -PropertyType ExpandString | Out-Null
    }

    AfterEach {
        & $script:AuditScript -Uninstall | Out-Null
        Remove-Item -LiteralPath $script:Entry -ErrorAction SilentlyContinue
        # Pester would follow a junction when it clears its drive.
        Get-ChildItem -LiteralPath $script:Person -Recurse -Directory -Force | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint } | ForEach-Object { $_.Delete() }
    }

    AfterAll { & auditpol.exe /restore "/file:$script:Saved" | Out-Null }

    It 'changes nothing in a preview' {
        & $script:AuditScript -WhatIf | Out-Null
        Get-AuditEntry "$script:Person\.npmrc" | Should -BeNullOrEmpty
        foreach ($path in $script:Notes, $script:Copy) { Test-Path -LiteralPath $path | Should -BeFalse -Because $path }
        Get-ScheduledTask -TaskPath '\HyperI\' -TaskName FileAudit -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
        & $script:AuditScript | Out-Null
        $held = { (Get-Item -LiteralPath $script:Notes).GetValueNames() | Sort-Object }
        $before = & $held
        & $script:AuditScript -Uninstall -WhatIf | Out-Null
        & $held | Should -Be $before
        Get-AuditEntry "$script:Person\.npmrc" | Should -Be $script:Ours
        (Get-ScheduledTask -TaskPath '\HyperI\' -TaskName FileAudit).State | Should -Not -Be 'Disabled'
        Test-Path -LiteralPath $script:Copy | Should -BeTrue
    }

    It 'audits reads of each login file, then changes nothing, and a removal leaves every file as it was' {
        # One its owner keeps the system and administrators out of.
        New-Item -ItemType File -Path "$script:Person\.kube\config" -Value 'a login' -Force | Out-Null
        & icacls.exe "$script:Person\.kube\config" /inheritance:r /grant '*S-1-5-32-546:R' | Out-Null
        & icacls.exe "$script:Person\.kube\config" /setowner '*S-1-5-32-546' | Out-Null
        # A site's own entries: the same one, one of another account and one of more rights.
        foreach ($name in '.cargo\credentials.toml', '.netrc', '.pypirc') { New-Item -ItemType File -Path "$script:Person\$name" -Value 'a login' -Force | Out-Null }
        Add-SiteEntry "$script:Person\.cargo\credentials.toml" 'ReadData'
        Add-SiteEntry "$script:Person\.netrc" 'WriteData' 'S-1-5-11'
        Add-SiteEntry "$script:Person\.pypirc" 'WriteData'
        $names = '.aws\credentials', '.npmrc', '.cargo\credentials.toml', '.netrc', '.pypirc'
        $state = { $names | ForEach-Object { $file = "$script:Person\$_"; "$_ $((Get-Acl -LiteralPath $file).Sddl) $((Get-AuditEntry $file) -join ', ')" } }
        $before = & $state
        # Who can open each one.
        $open = { $names | ForEach-Object { "$_ $((Get-Acl -LiteralPath "$script:Person\$_").Sddl)" } }
        $could = & $open
        try {
            $done = Get-Done (& $script:AuditScript)
            foreach ($name in '.aws\credentials', '.npmrc', '.kube\config', '.netrc', '.pypirc') { $done[$name] | Should -Be 'Added' -Because $name }
            $done['.cargo\credentials.toml'] | Should -Be 'Unchanged'
            $done.Count | Should -Be 6
            Get-AuditEntry "$script:Person\.npmrc" | Should -Be $script:Ours
            Get-AuditEntry "$script:Person\.netrc" | Should -Be $script:Ours, 'S-1-5-11 2 Success'
            # As Windows holds it, because Get-Acl shows the two as one.
            $file = New-Object HyperI.AuditedFile("\\?\$script:Person\.pypirc", $false)
            try { (New-Object Security.AccessControl.RawSecurityDescriptor($file.Read(), 0)).GetSddlForm('Audit') | Should -Match '\(AU;SA;CC;;;WD\)\(AU;SA;DC;;;WD\)' }
            finally { $file.Dispose() }
            & $open | Should -Be $could
            $held = { $key = Get-Item -LiteralPath $script:Notes; $key.GetValueNames() -like "$script:Person\*" | Sort-Object | ForEach-Object { "$_ $($key.GetValue($_))" } }
            $first = & $held
            @($first).Count | Should -Be 5
            # Every row, the copy and the task too.
            (& $script:AuditScript).Action | Sort-Object -Unique | Should -Be 'Unchanged'
            & $held | Should -Be $first
            & $open | Should -Be $could
            $done = Get-Done (& $script:AuditScript -Uninstall)
            foreach ($name in '.aws\credentials', '.npmrc', '.kube\config', '.netrc', '.pypirc') { $done[$name] | Should -Be 'Removed' -Because $name }
            $done.Count | Should -Be 5
            & $state | Should -Be $before
            foreach ($path in $script:Notes, $script:Copy) { Test-Path -LiteralPath $path | Should -BeFalse -Because $path }
            Get-ScheduledTask -TaskPath '\HyperI\' -TaskName FileAudit -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
            & $script:AuditScript -Uninstall | Should -BeNullOrEmpty
        }
        finally {
            & takeown.exe /f "$script:Person\.kube\config" /a | Out-Null
            & icacls.exe "$script:Person\.kube\config" /reset | Out-Null
        }
    }

    It 'audits writes to the files of the computer, and a removal leaves them as they were' {
        $hosts = "$env:SystemRoot\System32\drivers\etc\hosts"
        $keys = "$env:ProgramData\ssh\administrators_authorized_keys"
        $files = @($hosts, $keys) + @(foreach ($folder in "$env:SystemRoot\System32\WindowsPowerShell\v1.0", "$env:SystemRoot\SysWOW64\WindowsPowerShell\v1.0", "$env:ProgramFiles\PowerShell\7") {
                # Microsoft's page spells it with a capital, and a query compares it as it is on disk.
                if ($folder -like '*\SysWOW64\*') { "$folder\Profile.ps1" } else { "$folder\profile.ps1" }
                "$folder\Microsoft.PowerShell_profile.ps1"
            })
        $kept = @{}
        $files | Where-Object { Test-Path -LiteralPath $_ } | ForEach-Object { $kept[$_] = [IO.File]::ReadAllBytes($_) }
        $made = @(foreach ($file in $files | Where-Object { -not (Test-Path -LiteralPath $_) }) {
                $folder = Split-Path -Parent $file
                if (-not (Test-Path -LiteralPath $folder)) { New-Item -ItemType Directory -Path $folder | Out-Null; $folder }
                New-Item -ItemType File -Path $file -Value '# a' | Out-Null
                $file
            })
        $seconds = "$hosts.hyperi", "$keys.hyperi", "$($files[2]).hyperi"
        try {
            # A site's entry with one of the three rights, on a file that one is enough for to look audited.
            $part = $files[-1]
            Add-SiteEntry $part 'WriteData'
            $state = { $files | ForEach-Object { "$_ $((Get-AuditEntry $_) -join ', ')" } }
            $before = & $state
            $did = @{}
            New-Item -ItemType HardLink -Path $seconds[0] -Target $hosts | Out-Null
            New-Item -ItemType HardLink -Path $seconds[1] -Target $keys | Out-Null
            New-Item -ItemType HardLink -Path $seconds[2] -Target $files[2] | Out-Null
            & $script:AuditScript | ForEach-Object { $did[$_.Step] = $_.Action }
            # Windows gives the hosts file a second name, and nothing else gets one.
            $did[$keys], $did[$files[2]] | Should -Be 'LeftOut', 'LeftOut'
            Remove-Item -LiteralPath $seconds[1], $seconds[2]
            & $script:AuditScript | Where-Object { $_.Step -in $keys, $files[2] } | ForEach-Object { $did[$_.Step] = $_.Action }
            foreach ($file in $files) {
                $did[$file] | Should -Be 'Added' -Because $file
                # WriteData, AppendData and Delete.
                Get-AuditEntry $file | Should -Contain "S-1-1-0 $(0x10006) Success" -Because $file
            }
            $since = Get-Date
            # A site's own entry has Windows log writes to this one, which the collector doesn't ask for.
            $other = "$script:Person\notes.txt"
            New-Item -ItemType File -Path $other | Out-Null
            Add-SiteEntry $other 'WriteData'
            foreach ($file in $files + $other) { & cmd.exe /c "echo # hyperi>>`"$file`"" }
            $asked = [xml](Get-Content -LiteralPath (Join-Path $script:Wef 'hyperi-wef-developer.xml') -Raw)
            $written = {
                param([string]$Query)
                Get-WinEvent -FilterXml ([xml]"<QueryList>$Query</QueryList>") -ErrorAction SilentlyContinue | Where-Object { $_.TimeCreated -ge $since } | ForEach-Object {
                    $fields = @{}
                    ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $fields[$_.Name] = $_.'#text' }
                    if ($fields.ProcessName -like '*\cmd.exe') { $fields.ObjectName }
                }
            }
            $deadline = (Get-Date).AddSeconds(60)
            do {
                Start-Sleep -Milliseconds 500
                $logged = @(& $written "<Query Id='0' Path='Security'><Select Path='Security'>*[System[(EventID=4663)]]</Select></Query>")
                $missing = @($files + $other | Where-Object { $logged -notcontains $_ })
            } while ($missing.Count -and (Get-Date) -lt $deadline)
            $missing | Should -BeNullOrEmpty -Because 'Windows logs a write to each'
            & $written $asked.SelectSingleNode("//Query[@Id='121']").OuterXml | Sort-Object -Unique | Should -Be ($files | Sort-Object)
            & $written $asked.SelectSingleNode("//Query[@Id='120']").OuterXml | Should -BeNullOrEmpty -Because 'it asks for reads'
            & $script:AuditScript -Uninstall | Out-Null
            & $state | Should -Be $before
        }
        finally {
            foreach ($file in $kept.Keys) { [IO.File]::WriteAllBytes($file, $kept[$file]) }
            $seconds | Where-Object { Test-Path -LiteralPath $_ } | ForEach-Object { Remove-Item -LiteralPath $_ }
            [array]::Reverse($made)
            $made | ForEach-Object { Remove-Item -LiteralPath $_ }
        }
    }

    It 'follows no link, and has the host sign in to no other computer' {
        # What a person could put in a file's place, to have the system change another or reach theirs.
        New-Item -ItemType Junction -Path "$script:Person\.docker" -Target $script:Else | Out-Null
        foreach ($name in 'pypirc', 'netrc') { New-Item -ItemType File -Path "$script:Else\$name" -Value 'a login' | Out-Null }
        New-Item -ItemType HardLink -Path "$script:Person\.pypirc" -Target "$script:Else\pypirc" | Out-Null
        New-Item -ItemType SymbolicLink -Path "$script:Person\.netrc" -Target "$script:Else\netrc" | Out-Null
        New-Item -ItemType Directory -Path "$script:Person\.vault-token" | Out-Null
        & cmd.exe /c "mklink /d `"$script:Person\.kube`" \\localhost\hyperi-no-such-share" | Out-Null
        $said = @(& $script:AuditScript)
        $done = Get-Done $said
        foreach ($name in '.docker\config.json', '.pypirc', '.netrc', '.vault-token', '.kube\config') { $done[$name] | Should -Be 'LeftOut' -Because $name }
        # Windows would say that the share isn't there, had it asked.
        ($said | Where-Object { $_.Step -eq "$script:Person\.kube\config" }).Detail | Should -Be 'A link is on the way to it'
        foreach ($name in 'config.json', 'pypirc', 'netrc') { Get-AuditEntry "$script:Else\$name" | Should -BeNullOrEmpty -Because $name }
    }

    It 'leaves out a profile that is itself a link' {
        $real = "$script:Person-real"
        Rename-Item -LiteralPath $script:Person -NewName (Split-Path -Leaf $real)
        New-Item -ItemType Junction -Path $script:Person -Target $real | Out-Null
        try {
            (& $script:AuditScript | Where-Object { $_.Step -eq $script:Person }).Action | Should -Be 'LeftOut'
            Get-AuditEntry "$real\.npmrc" | Should -BeNullOrEmpty
        }
        finally {
            [IO.Directory]::Delete($script:Person)
            Rename-Item -LiteralPath $real -NewName (Split-Path -Leaf $script:Person)
        }
    }

    It 'takes its entry off the file it put it on, and off no other' {
        foreach ($name in '.netrc', '_netrc', '.git-credentials', '.databrickscfg') { New-Item -ItemType File -Path "$script:Person\$name" -Value 'a login' | Out-Null }
        & $script:AuditScript | Out-Null
        # Another file with a site's entry, a link, a second name, a wider entry and one that is gone.
        Remove-Item -LiteralPath "$script:Person\.netrc", "$script:Person\_netrc", "$script:Person\.databrickscfg"
        New-Item -ItemType File -Path "$script:Person\.netrc" -Value 'another' | Out-Null
        Add-SiteEntry "$script:Person\.netrc" 'ReadData'
        Add-SiteEntry "$script:Else\config.json" 'ReadData'
        New-Item -ItemType SymbolicLink -Path "$script:Person\_netrc" -Target "$script:Else\config.json" | Out-Null
        New-Item -ItemType HardLink -Path "$script:Else\second" -Target "$script:Person\.npmrc" | Out-Null
        Add-SiteEntry "$script:Person\.git-credentials" 'ReadData, WriteData'
        $done = Get-Done (& $script:AuditScript -Uninstall)
        $done['.netrc'] | Should -Be 'LeftOut'
        $done['_netrc'] | Should -Be 'LeftOut'
        $done['.npmrc'] | Should -Be 'Removed'
        $done['.git-credentials'] | Should -Be 'Forgotten'
        $done.ContainsKey('.databrickscfg') | Should -BeFalse
        foreach ($path in "$script:Person\.netrc", "$script:Else\config.json") { Get-AuditEntry $path | Should -Be $script:Ours -Because $path }
        Get-AuditEntry "$script:Else\second" | Should -BeNullOrEmpty
        Get-AuditEntry "$script:Person\.git-credentials" | Should -Be 'S-1-1-0 3 Success'
        Test-Path -LiteralPath $script:Notes | Should -BeFalse
    }

    It 'has Windows name the program that reads one, and makes no such event itself' {
        & $script:AuditScript | Out-Null
        $since = Get-Date
        & $script:AuditScript -FilesOnly | Out-Null
        & cmd.exe /c "type `"$script:Person\.npmrc`"" | Should -Be 'a login'
        $select = ([xml](Get-Content -LiteralPath (Join-Path $script:Wef 'hyperi-wef-developer.xml') -Raw)).SelectSingleNode("//Query[@Id='120']/Select").InnerText
        $read = {
            Get-WinEvent -LogName Security -FilterXPath $select -ErrorAction SilentlyContinue | Where-Object { $_.TimeCreated -ge $since } | ForEach-Object {
                $fields = @{}
                ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $fields[$_.Name] = $_.'#text' }
                if ($fields.ObjectName -eq "$script:Person\.npmrc") { Split-Path -Leaf $fields.ProcessName }
            }
        }
        $deadline = (Get-Date).AddSeconds(60)
        while (@(& $read) -notcontains 'cmd.exe' -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
        & $read | Should -Contain 'cmd.exe'
        & $read | Should -Not -Contain 'powershell.exe'
    }

    It 'finds a new file by its daily task, which runs as the system from a folder of administrators' {
        & $script:AuditScript | Out-Null
        New-Item -ItemType File -Path "$script:Person\_netrc" -Value 'a login' | Out-Null
        $scheduler = New-Object -ComObject Schedule.Service
        $scheduler.Connect()
        $task = $scheduler.GetFolder('\HyperI').GetTask('FileAudit')
        ([xml]$task.Xml).Task.Principals.Principal.UserId | Should -Be 'S-1-5-18'
        $task.NextRunTime | Should -BeGreaterThan (Get-Date)
        $task.NextRunTime | Should -BeLessThan (Get-Date).AddHours(26)
        [void]$task.Run($null)
        $deadline = (Get-Date).AddMinutes(5)
        while (-not (Get-AuditEntry "$script:Person\_netrc") -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
        Get-AuditEntry "$script:Person\_netrc" | Should -Be $script:Ours
        $wide = (Get-Acl -LiteralPath "$script:Copy\Set-HyperiFileAudit.ps1").Access | Where-Object {
            $_.FileSystemRights -band [Security.AccessControl.FileSystemRights]'WriteData, ChangePermissions, TakeOwnership, Delete' -and
            $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notmatch '^S-1-5-(18|32-544|80-956008885-.*)$'
        }
        $wide | Should -BeNullOrEmpty
        # A removal while it runs.
        $count = { $task.GetInstances(0).Count }
        $deadline = (Get-Date).AddMinutes(1)
        while ((& $count) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 100 }
        New-Item -ItemType File -Path "$script:Person\.pypirc" -Value 'a login' | Out-Null
        $deadline = (Get-Date).AddMinutes(1)
        [void]$task.Run($null)
        while (-not (& $count) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 20 }
        & $count | Should -Be 1
        (Get-Done (& $script:AuditScript -Uninstall))['_netrc'] | Should -Be 'Removed'
        Get-CimInstance -ClassName Win32_Process -Filter "Name = 'powershell.exe'" | Where-Object { $_.CommandLine -like '*Set-HyperiFileAudit.ps1*' } | Should -BeNullOrEmpty
        foreach ($name in '_netrc', '.pypirc') { Get-AuditEntry "$script:Person\$name" | Should -BeNullOrEmpty -Because $name }
    }

    It 'books its task again where <What>' -ForEach @(
        @{ What = 'it runs once'; Change = { Set-ScheduledTask @script:Booked -Trigger (New-ScheduledTaskTrigger -Once -At '2020-01-01') } }
        @{ What = 'it starts in years'; Change = { Set-ScheduledTask @script:Booked -Trigger (New-ScheduledTaskTrigger -Daily -At '2035-01-01') } }
        @{ What = 'it runs as a group'; Change = {
                $scheduler = New-Object -ComObject Schedule.Service
                $scheduler.Connect()
                $folder = $scheduler.GetFolder('\HyperI')
                $definition = $folder.GetTask('FileAudit').Definition
                $definition.Principal.UserId = ''
                $definition.Principal.GroupId = 'S-1-5-32-544'
                $definition.Principal.LogonType = 4
                # The first 4 is TASK_UPDATE and the second TASK_LOGON_GROUP.
                $folder.RegisterTaskDefinition('FileAudit', $definition, 4, $null, $null, 4)
            }
        }
        @{ What = 'it runs another program'; Change = { Set-ScheduledTask @script:Booked -Action (New-ScheduledTaskAction -Execute 'cmd.exe') } }
        @{ What = 'it is turned off'; Change = { Disable-ScheduledTask @script:Booked } }
        @{ What = 'any user could change it'; Change = {
                $scheduler = New-Object -ComObject Schedule.Service
                $scheduler.Connect()
                $scheduler.GetFolder('\HyperI').GetTask('FileAudit').SetSecurityDescriptor('O:BAG:SYD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;BU)', 0)
            }
        }
    ) {
        & $script:AuditScript | Out-Null
        & $Change | Out-Null
        $book = { & $script:AuditScript | Where-Object { $_.Step -eq 'Daily task' } }
        (& $book).Action | Should -Be 'Updated'
        & $book | Should -BeNullOrEmpty
    }

    It 'finds people whose folder of profiles has moved, and leaves out one on a server' {
        $folder = Split-Path $script:Person
        Rename-Item -LiteralPath $folder -NewName (Split-Path -Leaf "$folder-moved")
        New-Item -ItemType Junction -Path $folder -Target "$folder-moved" | Out-Null
        try {
            (& $script:AuditScript | Where-Object { $_.Step -eq "$folder-moved\person\.npmrc" }).Action | Should -Be 'Added'
            Get-AuditEntry "$folder-moved\person\.npmrc" | Should -Be $script:Ours
            & $script:AuditScript -Uninstall | Out-Null
            Get-AuditEntry "$folder-moved\person\.npmrc" | Should -BeNullOrEmpty
            Set-ItemProperty -LiteralPath $script:Entry -Name ProfileImagePath -Value '\\localhost\C$\person'
            (& $script:AuditScript | Where-Object { $_.Step -eq '\\localhost\C$\person' }).Detail | Should -Be 'It is not on a disk of this computer'
        }
        finally {
            & $script:AuditScript -Uninstall | Out-Null
            [IO.Directory]::Delete($folder)
            Rename-Item -LiteralPath "$folder-moved" -NewName (Split-Path -Leaf $folder)
        }
    }

    It 'takes itself off by its daily run once the policy is gone, and tries again where a file fails' {
        $policy = 'HKLM:\SOFTWARE\Policies\HyperI'
        $daily = { & "$script:Copy\Set-HyperiFileAudit.ps1" -FilesOnly -ByPolicy }
        try {
            # Windows can run the start-up script before its policy's settings are there.
            & $script:AuditScript -ByPolicy | Out-Null
            New-Item -Path "$policy\FileAudit" -Force | New-ItemProperty -Name Enabled -Value 1 -PropertyType DWord | Out-Null
            (Get-ScheduledTask -TaskPath '\HyperI\' -TaskName FileAudit).Actions.Arguments | Should -BeLike '* -FilesOnly -ByPolicy'
            & $daily | Out-Null
            Get-AuditEntry "$script:Person\.npmrc" | Should -Be $script:Ours
            Remove-Item -LiteralPath $policy -Recurse
            # Windows can't open a file by this name.
            $held = "$script:Person\<held>"
            New-ItemProperty -LiteralPath $script:Notes -Name $held -Value 'another' | Out-Null
            foreach ($run in 1, 2) { (& $daily | Where-Object { $_.Step -eq $held }).Action | Should -Be 'Failed' -Because "run $run tries it" }
            Get-AuditEntry "$script:Person\.npmrc" | Should -BeNullOrEmpty
            foreach ($path in $script:Notes, $script:Copy) { Test-Path -LiteralPath $path | Should -BeTrue -Because $path }
            Remove-ItemProperty -LiteralPath $script:Notes -Name $held
            Start-ScheduledTask -TaskPath '\HyperI\' -TaskName FileAudit
            $deadline = (Get-Date).AddMinutes(5)
            while ((Test-Path -LiteralPath $script:Notes) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
            foreach ($path in $script:Notes, $script:Copy) { Test-Path -LiteralPath $path | Should -BeFalse -Because $path }
            Get-ScheduledTask -TaskPath '\HyperI\' -TaskName FileAudit -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
        }
        finally { Remove-Item -LiteralPath $policy -Recurse -ErrorAction SilentlyContinue }
    }
}

# On a domain controller the SYSVOL share is the real one.
Describe 'New-HyperiWefGpo' -Skip:([bool](Get-SmbShare -Name 'SYSVOL' -ErrorAction SilentlyContinue)) {
    BeforeAll {
        # Stand-ins for the domain: SYSVOL is a share on this host, and the directory is this table.
        $GpoStandIn = @{ Made = @{}; Objects = @{}; Object = $null; Links = @{}; Shared = $false; Values = @(); Fewest = [int]::MaxValue; Audit = @{}; AuditWrites = 0; Classes = @{ user = [guid]::NewGuid(); group = [guid]::NewGuid(); computer = [guid]::NewGuid(); 'msDS-GroupManagedServiceAccount' = [guid]::NewGuid(); dnsNode = [guid]::NewGuid() } }
        $PolicyRoot = '\A.*\\(?:Windows|CurrentVersion\\Policies)\\(?=EventLog|PowerShell|System)'
        $share = Join-Path $TestDrive 'sysvol'
        New-Item -ItemType Directory -Path $share | Out-Null
        New-SmbShare -Name 'SYSVOL' -Path $share -FullAccess "$env:USERDOMAIN\$env:USERNAME" | Out-Null
        $GpoStandIn.Shared = $true
        $commands = @{
            'Get-ADDomain'             = { [pscustomobject]@{ PDCEmulator = $env:COMPUTERNAME; DNSRoot = 'localhost'; DistinguishedName = 'DC=example,DC=com' } }
            'Get-GPO'                  = { if ($GpoStandIn.Made.ContainsKey($args[3])) { $GpoStandIn.Made[$args[3]] } }
            'New-GPO'                  = {
                $made = [pscustomobject]@{ DisplayName = $args[3]; Id = [guid]::NewGuid(); GpoStatus = 'AllSettingsEnabled'; Description = $args[5] }
                $GpoStandIn.Made[$args[3]] = $made
                $GpoStandIn.Object = [pscustomobject]@{ gPCMachineExtensionNames = ''; versionNumber = 0 }
                $GpoStandIn.Objects["$($made.Id)"] = $GpoStandIn.Object
                $made
            }
            'Remove-GPO'               = { foreach ($name in @($GpoStandIn.Made.Keys)) { if ($GpoStandIn.Made[$name].Id -eq $args[3]) { $GpoStandIn.Made.Remove($name) } } }
            'Remove-GPRegistryValue'   = { $gone = "$($args[5] -replace $PolicyRoot) $($args[7]) *"; $GpoStandIn.Values = @($GpoStandIn.Values | Where-Object { $_ -notlike $gone }); $GpoStandIn.Fewest = [Math]::Min($GpoStandIn.Fewest, $GpoStandIn.Values.Count) }
            'Get-GPRegistryValue'      = {
                $key = $args[5] -replace $PolicyRoot
                $held = @($GpoStandIn.Values | Where-Object { $_ -like "$key *" })
                if ($GpoStandIn['Broken']) { throw 'The RPC server is unavailable' }
                if (-not $held) { throw (New-Object ArgumentException 'The key holds nothing') }
                $held | ForEach-Object { [pscustomobject]@{ ValueName = ($_.Substring($key.Length + 1) -split ' ')[0]; HasValue = $true } }
            }
            'Get-ADDomainController'   = { [pscustomobject]@{ HostName = 'dc1.example.com' } }
            'Get-ADObject'             = {
                if ($args -contains '-LDAPFilter') {
                    # A GPO's links by the id in the filter. Nothing has an SPN.
                    if ("$args" -match 'gPLink=\*\{(.+)\}' -and "$args" -notmatch 'CN=Sites' -and $GpoStandIn.Links.ContainsKey($Matches[1])) { [pscustomobject]@{ DistinguishedName = $GpoStandIn.Links[$Matches[1]] } }
                    return
                }
                $filter = if ($args -contains '-Filter') { "$($args[[array]::IndexOf($args, '-Filter') + 1])" } else { '' }
                if ($filter -match "\AlDAPDisplayName -eq '(.+)'\z") { if ($GpoStandIn.Classes.ContainsKey($Matches[1])) { [pscustomobject]@{ schemaIDGUID = $GpoStandIn.Classes[$Matches[1]].ToByteArray() } } }
                elseif ($filter) { $true }
                elseif ("$args" -match 'CN=\{(.+?)\}') { $GpoStandIn.Objects[$Matches[1]] }
                else { $GpoStandIn.Object }
            }
            'Get-ADGroup'              = { if ($args[3] -eq 'S-1-5-32-573') { [pscustomobject]@{ Description = 'Reads logs & "more"' } } }
            'Get-ADRootDSE'            = { [pscustomobject]@{ schemaNamingContext = 'CN=Schema,CN=Configuration,DC=example,DC=com'; configurationNamingContext = 'CN=Configuration,DC=example,DC=com'; namingContexts = 'DC=example,DC=com', 'DC=DomainDnsZones,DC=example,DC=com' } }
            # Each object's security as the directory holds it, in bytes.
            'Get-Acl'                  = {
                if ($args -notcontains '-Audit') { throw 'Get-Acl gives no audit entries without -Audit' }
                $acl = New-Object DirectoryServices.ActiveDirectorySecurity
                if ($GpoStandIn.Audit.ContainsKey($args[1])) { $acl.SetSecurityDescriptorBinaryForm($GpoStandIn.Audit[$args[1]]) }
                $acl
            }
            'Set-Acl'                  = { $GpoStandIn.AuditWrites++; $GpoStandIn.Audit[$args[1]] = $args[3].GetSecurityDescriptorBinaryForm() }
            'Set-GPRegistryValue'      = {
                $name = "$($args[5] -replace $PolicyRoot) $($args[7])"
                $GpoStandIn.Values = @($GpoStandIn.Values | Where-Object { $_ -notlike "$name *" }) + "$name $($args[9]) $($args[11])"
            }
            'Set-ADObject'             = { foreach ($name in $args[5].Keys) { $args[3].$name = $args[5][$name] } }
        }
        foreach ($name in $commands.Keys) { Set-Item -Path "function:$name" -Value $commands[$name] }
        $script:GpoScript = Join-Path $script:Wef 'New-HyperiWefGpo.ps1'
        function Get-StartupSetting {
            param($Gpo)
            Get-Content -LiteralPath "\\localhost\SYSVOL\localhost\Policies\{$($Gpo.Id)}\Machine\Scripts\psscripts.ini" | Where-Object { $_ -like '0Parameters=*' }
        }
        $script:Own = Join-Path $TestDrive 'our profile.json'
        Set-Content -LiteralPath $script:Own -Value '{"schema":1,"name":"ours","version":"7","extends":"cnsa2"}'
        Set-Content -LiteralPath $script:Own -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3"
    }

    AfterAll { if ($GpoStandIn.Shared) { Remove-SmbShare -Name 'SYSVOL' -Force } }

    It 'makes one GPO with <What>, which a host can run' -ForEach @(
        @{ What = 'a built-in profile'; Prefix = 'BuiltIn'; Given = @{ TlsCheckProfile = 'cnsa2-strict' }; Files = 'compliance.json', 'Install-HyperiTlsCheck.ps1', 'Invoke-HyperiTlsCheck.ps1' }
        @{ What = 'a profile of your own'; Prefix = 'Own'; Given = $null; Files = 'compliance.json', 'Install-HyperiTlsCheck.ps1', 'Invoke-HyperiTlsCheck.ps1', 'profile.json' }
    ) {
        if (-not $Given) { $Given = @{ TlsCheckProfilePath = $script:Own } }
        $made = & $script:GpoScript -Profiles tls-check -Prefix $Prefix @Given
        $made.DisplayName | Should -Be "$Prefix TLS check"
        # By the domain's name, which is localhost here, and never the domain controller's.
        $folder = "\\localhost\SYSVOL\localhost\Policies\{$($made.Id)}\Machine\Scripts"
        $found = Get-ChildItem -LiteralPath "$folder\Startup"
        $found.Name | Sort-Object | Should -Be ($Files | Sort-Object)
        $found | ForEach-Object { Get-Item -LiteralPath $_.FullName -Stream Zone.Identifier -ErrorAction SilentlyContinue } | Should -BeNullOrEmpty
        $GpoStandIn.Object.versionNumber | Should -Be 1
        $GpoStandIn.Object.gPCMachineExtensionNames | Should -BeLike '*{42B5FAAE-6536-11D2-AE5A-0000F87571E3}*'
        $line = Get-Content -LiteralPath "$folder\psscripts.ini" | Where-Object { $_ -like '0Parameters=*' }
        $line | Should -Be $(if ($Files -contains 'profile.json') { "0Parameters=-TlsCheckProfilePath `"$folder\Startup\profile.json`"" } else { '0Parameters=-TlsCheckProfile cnsa2-strict' })
        # What Group Policy starts, with -WhatIf, so a file or a name that is wrong stops it here.
        $start = "-NoProfile -ExecutionPolicy Bypass -File `"$folder\Startup\Install-HyperiTlsCheck.ps1`" $($line -replace '\A0Parameters=') -WhatIf"
        (Start-Process -FilePath powershell.exe -ArgumentList $start -NoNewWindow -Wait -PassThru).ExitCode | Should -Be 0
    }

    It 'makes it beside the other two' {
        $made = & $script:GpoScript -SubscriptionManager 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60' -SkipPreflight -Profiles 'medium,tls-check' -Prefix 'Three'
        $made.DisplayName | Should -Be 'Three audit policy', 'Three WEF client', 'Three TLS check'
    }

    It 'makes one GPO that puts hosts back, which a host can run' {
        $made = & $script:GpoScript -RemoveFromHosts -Prefix 'Leaving'
        $made.DisplayName | Should -Be 'Leaving removal'
        $folder = "\\localhost\SYSVOL\localhost\Policies\{$($made.Id)}\Machine\Scripts"
        $lines = Get-Content -LiteralPath "$folder\psscripts.ini" | Where-Object { $_ -match '\A\d' }
        $lines | Should -Be '0CmdLine=Install-HyperiTlsCheck.ps1', '0Parameters=-Uninstall', '1CmdLine=Set-HyperiFileAudit.ps1', '1Parameters=-Uninstall', '2CmdLine=Set-HyperiRunKeyAudit.ps1', '2Parameters=-Uninstall', '3CmdLine=Set-HyperiWefHost.ps1', '3Parameters=-Uninstall'
        foreach ($name in (Get-ChildItem -LiteralPath "$folder\Startup").Name) {
            (Start-Process -FilePath powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$folder\Startup\$name`" -Uninstall -WhatIf" -NoNewWindow -Wait -PassThru).ExitCode | Should -Be 0 -Because $name
        }
        (& $script:GpoScript -RemoveFromHosts -Prefix 'Leaving').Action | Should -Be 'Unchanged'
        (& $script:GpoScript -RemoveFromHosts -Purge -UpdateLinked -Prefix 'Leaving').Action | Should -Be 'Updated'
        $lines[1] += ' -Purge'
        Get-Content -LiteralPath "$folder\psscripts.ini" | Where-Object { $_ -match '\A\d' } | Should -Be $lines
        (& $script:GpoScript -Uninstall -Prefix 'Leaving').Action | Should -Be 'Deleted'
    }

    It 'gives <Asked> script blocks <Blocks>, in a log of <Size> MB' -ForEach @(
        @{ Asked = 'medium'; Given = @{}; Blocks = 'as the host has them'; Size = 0 }
        @{ Asked = 'high'; Given = @{ Profiles = 'high' }; Blocks = 'on'; Size = 64 }
        @{ Asked = 'low,jump'; Given = @{ Profiles = 'low,jump' }; Blocks = 'on'; Size = 64 }
        @{ Asked = 'medium, told to'; Given = @{ ScriptBlocks = 'true'; PowerShellLogSizeMB = 100 }; Blocks = 'on'; Size = 100 }
        @{ Asked = 'high, told not to'; Given = @{ Profiles = 'high'; ScriptBlocks = 'false' }; Blocks = 'off'; Size = 0 }
    ) {
        $GpoStandIn.Values = @()
        $made = & $script:GpoScript -SubscriptionManager 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60' -SkipPreflight -Prefix "Blocks $Asked" @Given
        $value = @{ on = 1; off = 0 }[$Blocks]
        "$($GpoStandIn.Values | Where-Object { $_ -like 'PowerShell\*' })" | Should -Be $(if ($null -ne $value) { "PowerShell\ScriptBlockLogging EnableScriptBlockLogging DWord $value" } else { '' })
        Get-StartupSetting $made[1] | Should -Be "0Parameters=-SecurityLogSizeMB 192$(if ($Size) { " -PowerShellLogSizeMB $Size" })"
    }

    It 'puts the command line in 4688 only where told to' {
        $GpoStandIn.Values = @()
        & $script:GpoScript -SubscriptionManager 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60' -SkipPreflight -Prefix 'Plain' | Out-Null
        $GpoStandIn.Values | Where-Object { $_ -like '*CmdLine*' } | Should -BeNullOrEmpty
        & $script:GpoScript -SubscriptionManager 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60' -SkipPreflight -Prefix 'No Sysmon' -CommandLines true | Out-Null
        $GpoStandIn.Values | Should -Contain 'System\Audit ProcessCreationIncludeCmdLine_Enabled DWord 1'
    }

    It 'audits files only where told to' {
        $given = @{ SubscriptionManager = 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60'; SkipPreflight = $true }
        $read = {
            param($Gpo)
            $folder = "\\localhost\SYSVOL\localhost\Policies\{$($Gpo.Id)}\Machine"
            $row = Import-Csv -LiteralPath "$folder\Microsoft\Windows NT\Audit\audit.csv" | Where-Object { $_.Subcategory -eq 'Audit File System' }
            "$($row.'Inclusion Setting')"
            (Get-ChildItem -LiteralPath "$folder\Scripts\Startup").Name | Sort-Object
            Get-Content -LiteralPath "$folder\Scripts\psscripts.ini" | Where-Object { $_ -match '\A\d' }
        }
        $asked = { @($GpoStandIn.Values) -like '*HyperI\FileAudit*' }
        $without = '', 'Set-HyperiRunKeyAudit.ps1', '0CmdLine=Set-HyperiRunKeyAudit.ps1', '0Parameters='
        $GpoStandIn.Values = @()
        & $read (& $script:GpoScript @given -Prefix 'Servers')[0] | Should -Be $without
        & $asked | Should -BeNullOrEmpty
        & $read (& $script:GpoScript @given -Prefix 'Developers' -FileAudit)[0] | Should -Be 'Success', 'Set-HyperiFileAudit.ps1', 'Set-HyperiRunKeyAudit.ps1', '0CmdLine=Set-HyperiRunKeyAudit.ps1', '0Parameters=', '1CmdLine=Set-HyperiFileAudit.ps1', '1Parameters=-ByPolicy'
        & $asked | Should -Be 'HKLM\Software\Policies\HyperI\FileAudit Enabled DWord 1'
        # Turned off again in the same policy.
        & $read (& $script:GpoScript @given -Prefix 'Developers')[0] | Should -Be $without
        & $asked | Should -BeNullOrEmpty
    }

    It 'names the group''s own description, which Windows would blank' {
        $made = & $script:GpoScript -SubscriptionManager 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60' -SkipPreflight -Prefix 'Readers'
        $groups = [xml](Get-Content -LiteralPath "\\localhost\SYSVOL\localhost\Policies\{$($made[1].Id)}\Machine\Preferences\Groups\Groups.xml" -Raw -Encoding UTF8)
        $groups.Groups.Group.Properties.description | Should -Be 'Reads logs & "more"'
    }

    It 'adds what the benchmarks ask for with compliance, one line a subcategory' {
        $policy = {
            param($Prefix, $Profiles)
            $made = & $script:GpoScript -SubscriptionManager 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60' -SkipPreflight -Prefix $Prefix -Profiles $Profiles
            $rows = @{}
            Import-Csv -LiteralPath "\\localhost\SYSVOL\localhost\Policies\{$($made[0].Id)}\Machine\Microsoft\Windows NT\Audit\audit.csv" | ForEach-Object { $rows.Add($_.'Subcategory GUID', $_.'Inclusion Setting') }
            $rows
        }
        $plain = & $policy 'Ours' 'medium'
        $strict = & $policy 'Benchmarks' 'medium,compliance'
        foreach ($row in Import-Csv -LiteralPath (Join-Path $script:Wef 'hyperi-windows-audit-policy-compliance.csv')) { $strict[$row.'Subcategory GUID'] | Should -Be $row.'Inclusion Setting' }
        foreach ($guid in $plain.Keys) { foreach ($outcome in $plain[$guid] -split ' and ') { $strict[$guid] | Should -Match $outcome -Because "$guid had it" } }
        $strict.Count | Should -BeGreaterThan $plain.Count
    }

    It 'has hosts give the Security log <Line>' -ForEach @(
        @{ Size = 300; Line = '-SecurityLogSizeMB 300' }
        @{ Size = 0; Line = '' }
    ) {
        $made = & $script:GpoScript -SubscriptionManager 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60' -SkipPreflight -Prefix "Sized $Size" -SecurityLogSizeMB $Size
        Get-StartupSetting $made[1] | Should -Be "0Parameters=$Line"
    }

    It 'points hosts at every collector given' {
        $GpoStandIn.Values = @()
        $given = 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60', 'Server=https://wec2.example.com:5986/wsman/SubscriptionManager/WEC,Refresh=60'
        & $script:GpoScript -SubscriptionManager $given -SkipPreflight -Prefix 'Several' | Out-Null
        @($GpoStandIn.Values | Where-Object { $_ -like '*\SubscriptionManager *' }) | Should -Be "EventLog\EventForwarding\SubscriptionManager 1 String $($given[0])", "EventLog\EventForwarding\SubscriptionManager 2 String $($given[1])"
    }

    Context 'on a second run' {
        BeforeAll {
            $script:One = 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60'
            $script:Two = 'Server=http://wec2.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60'
            $script:MakeAgain = { param([hashtable]$Given = @{}) $all = @{ SubscriptionManager = $script:One; Profiles = 'tls-check' }; foreach ($key in $Given.Keys) { $all[$key] = $Given[$key] }; & $script:GpoScript -SkipPreflight -Prefix 'Again' @all }
        }

        BeforeEach {
            $GpoStandIn.Values = @()
            foreach ($name in @($GpoStandIn.Made.Keys | Where-Object { $_ -like 'Again *' })) { $GpoStandIn.Made.Remove($name) }
            $script:First = & $script:MakeAgain
            $script:Client = $GpoStandIn.Made['Again WEF client']
        }

        AfterEach { $GpoStandIn.Links = @{} }

        It 'changes nothing where they hold what it would put there' {
            $script:First.Action | Should -Be 'Created', 'Created', 'Created'
            $before = $GpoStandIn.Objects["$($script:Client.Id)"].versionNumber
            $GpoStandIn.Links["$($script:Client.Id)"] = 'OU=Servers,DC=example,DC=com'
            $again = & $script:MakeAgain
            $again.Action | Should -Be 'Unchanged', 'Unchanged', 'Unchanged'
            $again.Id | Should -Be $script:First.Id
            $GpoStandIn.Objects["$($script:Client.Id)"].versionNumber | Should -Be $before
        }

        It 'updates one that is not linked, and leaves nothing of the old settings' {
            & $script:MakeAgain @{ SubscriptionManager = $script:Two, $script:One; SecurityLogSizeMB = 300; ScriptBlocks = 'true' } | Out-Null
            $GpoStandIn.Fewest = [int]::MaxValue
            $again = & $script:MakeAgain @{ SubscriptionManager = $script:Two }
            $again.Action | Should -Be 'Unchanged', 'Updated', 'Unchanged'
            $GpoStandIn.Fewest | Should -Be $GpoStandIn.Values.Count -Because 'a host that refreshes meanwhile still has its collector'
            $again.Id | Should -Be $script:First.Id
            @($GpoStandIn.Values | Where-Object { $_ -like '*\SubscriptionManager *' }) | Should -Be "EventLog\EventForwarding\SubscriptionManager 1 String $($script:Two)"
            Get-StartupSetting $again[1] | Should -Be '0Parameters=-SecurityLogSizeMB 192'
        }

        It 'finishes one that a run left halfway' {
            $script:Client.Description = $script:Client.Description -replace ' Contents .*'
            $GpoStandIn['Broken'] = $true
            try { { & $script:MakeAgain } | Should -Throw 'The RPC server is unavailable' }
            finally { $GpoStandIn.Remove('Broken') }
            $script:Client.Description | Should -Not -BeLike '* Contents *' -Because 'nothing says what it holds until it could be read'
            (& $script:MakeAgain).Action | Should -Be 'Unchanged', 'Updated', 'Unchanged'
        }

        It 'leaves one alone that <What>, until told to' -ForEach @(
            @{ What = 'is linked'; Do = { $GpoStandIn.Links["$($script:Client.Id)"] = 'OU=Servers,DC=example,DC=com' }; Said = '*is linked to OU=Servers,DC=example,DC=com*-UpdateLinked*' }
            @{ What = 'was edited'; Do = { $GpoStandIn.Objects["$($script:Client.Id)"].versionNumber += 1 }; Said = '*was edited since*' }
            @{ What = 'it did not make'; Do = { $script:Client.Description = 'Ours' }; Said = "*wasn't made by this script*" }
        ) {
            & $Do
            $held = $script:Client.Description
            $values = $GpoStandIn.Values
            { & $script:MakeAgain @{ SubscriptionManager = $script:Two } } | Should -Throw "Nothing was changed:*'Again WEF client'$Said"
            $script:Client.Description | Should -Be $held
            $GpoStandIn.Values | Should -Be $values
            (& $script:MakeAgain @{ SubscriptionManager = $script:Two; UpdateLinked = $true }).Action | Should -Be 'Unchanged', 'Updated', 'Unchanged'
        }

        It 'deletes what it made, and nothing while one is linked or not its own' {
            $made = $GpoStandIn.Made.Count
            $GpoStandIn.Links["$($script:Client.Id)"] = 'OU=Servers,DC=example,DC=com'
            { & $script:GpoScript -Uninstall -Prefix 'Again' } | Should -Throw 'Nothing was deleted:*linked to OU=Servers*'
            $GpoStandIn.Links = @{}
            $kept = $script:Client.Description
            $script:Client.Description = 'Ours'
            { & $script:GpoScript -Uninstall -Prefix 'Again' } | Should -Throw "Nothing was deleted:*wasn't made by this script*"
            $GpoStandIn.Made.Count | Should -Be $made
            $script:Client.Description = $kept
            $GpoStandIn.Objects["$($script:Client.Id)"].versionNumber += 1
            $actions = (& $script:GpoScript -Uninstall -Prefix 'Again').Action
            $actions[0, 2] | Should -Be 'Deleted', 'Deleted'
            $actions[1] | Should -BeLike 'Unchanged. Somebody has edited it since*'
            $GpoStandIn.Made.Count | Should -Be ($made - 2)
            $GpoStandIn.Objects["$($script:Client.Id)"].versionNumber -= 1
            (& $script:GpoScript -Uninstall -Prefix 'Again').Action | Should -Be 'Deleted'
            $GpoStandIn.Made.Count | Should -Be ($made - 3)
            & $script:GpoScript -Uninstall -Prefix 'Again' | Should -BeNullOrEmpty
        }
    }

    It 'checks every collector first, and <What>' -ForEach @(
        @{ What = 'passes the warnings on'; Second = 'Server=http://localhost:{0}/wsman/SubscriptionManager/WEC,Refresh=30'; Problem = '' }
        @{ What = 'makes no GPO where one fails'; Second = 'Server=http://wec2.example.com'; Problem = '*Pre-flight failed, nothing changed*Subscription manager: Expected*' }
    ) {
        Set-Item -Path 'function:Get-Module' -Value { [pscustomobject]@{ Name = 'found' } }
        Set-Item -Path 'function:Resolve-DnsName' -Value { [pscustomobject]@{ Type = 'A'; IPAddress = '127.0.0.1' } }
        $before = $GpoStandIn.Made.Count
        $listener = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0)
        $listener.Start()
        try {
            $port = $listener.LocalEndpoint.Port
            $given = "Server=http://localhost:$port/wsman/SubscriptionManager/WEC,Refresh=60", ($Second -f $port)
            $run = { & $script:GpoScript -SubscriptionManager $given -Prefix 'Checked' -WarningAction SilentlyContinue -WarningVariable script:Told | Out-Null }
            if ($Problem) { $run | Should -Throw $Problem }
            else { & $run }
        }
        finally { $listener.Stop() }
        "$script:Told" | Should -BeLike '*http/localhost is not registered*'
        $GpoStandIn.Made.Count - $before | Should -Be $(if ($Problem) { 0 } else { 2 })
    }

    It 'says the domain''s auditing changes at once, and takes its own entries away again' {
        $root = 'AD:\DC=example,DC=com'
        $zones = 'AD:\CN=MicrosoftDNS,DC=DomainDnsZones,DC=example,DC=com'
        $everyone = New-Object Security.Principal.SecurityIdentifier('S-1-1-0')
        $rules = {
            param($Path)
            @((Get-Acl -Path $Path -Audit).GetAuditRules($true, $false, [Security.Principal.SecurityIdentifier]))
        }
        # The site's own: another right on a class the script audits too, and reads of the whole domain.
        $own = New-Object DirectoryServices.ActiveDirectorySecurity
        $own.AddAuditRule((New-Object DirectoryServices.ActiveDirectoryAuditRule($everyone, [DirectoryServices.ActiveDirectoryRights]::ReadProperty, [Security.AccessControl.AuditFlags]::Failure, [DirectoryServices.ActiveDirectorySecurityInheritance]::Descendents, $GpoStandIn.Classes.user)))
        $own.AddAuditRule((New-Object DirectoryServices.ActiveDirectoryAuditRule($everyone, [DirectoryServices.ActiveDirectoryRights]::GenericRead, [Security.AccessControl.AuditFlags]::Success)))
        $GpoStandIn.Audit = @{ $root = $own.GetSecurityDescriptorBinaryForm() }
        $before = $own.GetSecurityDescriptorSddlForm('Audit')

        & $script:GpoScript -SubscriptionManager 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60' -SkipPreflight -Prefix 'Audited' -AuditReplication -AuditDirectoryChanges -WarningVariable warned -WarningAction SilentlyContinue | Out-Null
        "$warned" | Should -BeLike '*at once*-RemoveDomainAudit*'
        # Three replication rights, and two entries for each of five classes, beside the site's two.
        $added = @(& $rules $root)
        $added.Count | Should -Be 15
        foreach ($class in $GpoStandIn.Classes.Keys) {
            $changes = @($added | Where-Object { $_.InheritedObjectType -eq $GpoStandIn.Classes[$class] -and $_.AuditFlags -eq 'Success' })
            [int]$changes[0].ActiveDirectoryRights | Should -Be 0xD016B -Because $class
            $births = @($added | Where-Object { $_.ObjectType -eq $GpoStandIn.Classes[$class] })
            "$($births[0].ActiveDirectoryRights), $($births[0].AuditFlags), $($births[0].InheritanceType)" | Should -Be 'CreateChild, DeleteChild, Success, All' -Because $class
        }
        (& $rules $zones).Count | Should -Be 2

        $writes = $GpoStandIn.AuditWrites
        (& $script:GpoScript -AuditReplication -AuditDirectoryChanges -WarningAction SilentlyContinue).Action | Sort-Object -Unique | Should -Be 'Unchanged'
        $GpoStandIn.AuditWrites | Should -Be $writes -Because 'every entry is there already'

        $made = $GpoStandIn.Made.Count
        & $script:GpoScript -RemoveDomainAudit -AuditReplication -AuditDirectoryChanges -WarningVariable undone -WarningAction SilentlyContinue | ForEach-Object { $_.Action } | Sort-Object -Unique | Should -Be 'Updated'
        (Get-Acl -Path $root -Audit).GetSecurityDescriptorSddlForm('Audit') | Should -Be $before
        (& $rules $zones).Count | Should -Be 0
        $undone | Should -BeNullOrEmpty
        $GpoStandIn.Made.Count | Should -Be $made
    }

    It 'changes the domain''s auditing with no collector and no GPO' {
        $GpoStandIn.Audit = @{}
        $made = $GpoStandIn.Made.Count
        (& $script:GpoScript -AuditReplication -WarningAction SilentlyContinue).DisplayName | Should -Be 'Audit entries on DC=example,DC=com'
        $added = @((Get-Acl -Path 'AD:\DC=example,DC=com' -Audit).GetAuditRules($true, $false, [Security.Principal.SecurityIdentifier]))
        @($added.ObjectType.Guid | Sort-Object) | Should -Be '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2', '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2', '89e95b76-444d-4c62-991a-0facbeda640c'
        @($added | ForEach-Object { "$($_.ActiveDirectoryRights) $($_.AuditFlags)" } | Sort-Object -Unique) | Should -Be 'ExtendedRight Success'
        $GpoStandIn.Made.Count | Should -Be $made
    }

    It 'leaves an entry it was joined with, and says so' {
        $root = 'AD:\DC=example,DC=com'
        $wider = New-Object DirectoryServices.ActiveDirectorySecurity
        $wider.AddAuditRule((New-Object DirectoryServices.ActiveDirectoryAuditRule((New-Object Security.Principal.SecurityIdentifier('S-1-1-0')), [DirectoryServices.ActiveDirectoryRights]::GenericAll, [Security.AccessControl.AuditFlags]::Success, [DirectoryServices.ActiveDirectorySecurityInheritance]::Descendents, $GpoStandIn.Classes.user)))
        $GpoStandIn.Audit = @{ $root = $wider.GetSecurityDescriptorBinaryForm() }
        & $script:GpoScript -RemoveDomainAudit -AuditDirectoryChanges -WarningVariable left -WarningAction SilentlyContinue | Out-Null
        "$left" | Should -BeLike 'Left on *: 1 audit entries*'
        (Get-Acl -Path $root -Audit).GetSecurityDescriptorSddlForm('Audit') | Should -Be $wider.GetSecurityDescriptorSddlForm('Audit')
    }

    It 'takes -DomainControllerReaders by itself, with no GPO' {
        $before = $GpoStandIn.Made.Count
        $problem = $null
        try { & $script:GpoScript -DomainControllerReaders }
        catch { $problem = $_ }
        $asks = (Select-String -LiteralPath $script:GpoScript -Pattern '$readers.Properties' -SimpleMatch).LineNumber
        $problem.ScriptStackTrace | Should -BeLike "*New-HyperiWefGpo.ps1: line $asks*" -Because "no directory answers here: $problem"
        $GpoStandIn.Made.Count | Should -Be $before
    }

    It 'makes no GPO for <What>' -ForEach @(
        @{ What = 'a profile name it does not have'; Given = @{ Profiles = 'tls-check'; TlsCheckProfile = 'cnsa-2' }; Said = 'No built-in profile is named cnsa-2*' }
        @{ What = 'a profile that is not a JSON object'; Given = @{ Profiles = 'tls-check' }; Text = '[1]'; Said = "*can't be used: it is not a JSON object" }
        @{ What = 'a profile that is not JSON'; Given = @{ Profiles = 'tls-check' }; Text = '{'; Said = "*can't be used: it is not a JSON object" }
        @{ What = 'a profile with no version'; Given = @{ Profiles = 'tls-check' }; Text = '{"schema":1,"name":"ours"}'; Said = "*can't be used: the profile is not valid" }
        @{ What = 'a profile with a name nothing knows'; Given = @{ Profiles = 'tls-check' }; Text = '{"schema":1,"name":"ours","version":"1","groups":{"allow":["x25519x"]}}'; Said = '*x25519x is not a known name' }
        @{ What = 'a TLS profile without tls-check'; Given = @{ SubscriptionManager = 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60'; SkipPreflight = $true; TlsCheckProfile = 'cnsa2' }; Said = '*need tls-check in -Profiles*' }
        @{ What = 'a name no list has'; Given = @{ Profiles = 'medium,webb' }; Said = 'webb is no profile*' }
        @{ What = 'a level left out'; Given = @{ Profiles = 'tls-check'; LeaveOut = 'low' }; Said = '-LeaveOut takes no level*' }
        @{ What = 'a TLS check left out'; Given = @{ Profiles = 'tls-check'; LeaveOut = 'tls-check' }; Said = 'Give -SubscriptionManager*' }
        @{ What = 'a removal from hosts with an audit switch'; Given = @{ RemoveFromHosts = $true; AuditReplication = $true }; Said = '-RemoveFromHosts changes nothing in the domain*' }
        @{ What = 'an undo of nothing'; Given = @{ RemoveDomainAudit = $true }; Said = '-RemoveDomainAudit needs*' }
        @{ What = 'a run that asks for none'; Given = @{}; Said = 'Give -SubscriptionManager*' }
    ) {
        $asked = $Given.Clone()
        if ($Text) {
            $asked['TlsCheckProfilePath'] = Join-Path $TestDrive 'broken.json'
            Set-Content -LiteralPath $asked['TlsCheckProfilePath'] -Value $Text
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
        # Granted to WinRM alone, as a runner's image can have Wecsvc there already.
        foreach ($url in 'http://+:5985/wsman/', 'https://+:5986/wsman/') {
            & netsh.exe http delete urlacl "url=$url" | Out-Null
            & netsh.exe http add urlacl "url=$url" 'sddl=D:(A;;GX;;;S-1-5-80-569256582-2953403351-2909559716-1301513147-412116970)' | Out-Null
        }
        function Get-CollectorState {
            # Everything the installer changes on a server, one line each.
            $lines = @(Get-Service -Name Wecsvc, WinRM | ForEach-Object { "$($_.Name) $($_.StartType) $($_.Status)" })
            $lines += @(Get-ChildItem -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Listener' -ErrorAction SilentlyContinue | ForEach-Object { "Listener $($_.PSChildName)" })
            $lines += @(Get-NetFirewallRule -Group '@FirewallAPI.dll,-30267' -ErrorAction SilentlyContinue | ForEach-Object { "Rule $($_.Name) $($_.Enabled)" } | Sort-Object)
            foreach ($url in 'http://+:5985/wsman/', 'https://+:5986/wsman/') {
                $granted = [regex]::Match((& netsh.exe http show urlacl "url=$url") -join "`n", 'D:\([^\r\n]*').Value.Trim()
                $lines += "$url $granted"
            }
            $log = Get-WinEvent -ListLog ForwardedEvents
            ($lines + "ForwardedEvents $($log.IsEnabled) $($log.MaximumSizeInBytes)") -join "`n"
        }
        $script:Was = Get-CollectorState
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

    It 'filters noise as each run asks, and remembers nothing' {
        $noisy = Copy-NoisyWef -To (Join-Path $TestDrive 'collector')
        $said = {
            param([hashtable]$Asked)
            $steps = @(& (Join-Path $noisy 'Install-HyperiWecServer.ps1') @Asked -Confirm:$false 3>$null)
            # A subscription for a domain's computers can't start on a runner with no domain.
            $steps | Where-Object { $_.Step -eq 'Connect or configure' } | ForEach-Object { "$($_.Step): $($_.Action)" } | Should -BeNullOrEmpty
            $runs = Get-Drop -Query (@(& wecutil.exe es | Where-Object { $_ -like 'hyperi-wef*' } | ForEach-Object { & wecutil.exe gs $_ /f:xml }) -join "`n")
            $check = & (Join-Path $noisy 'Test-HyperiWefSetup.ps1') -Stage Collector | Where-Object { $_.Check -eq 'Event rules' }
            $check.Detail | Should -BeLike "*noise: $(if ($runs) { $runs -replace ',', ', ' } else { 'nothing' })."
            $runs
        }
        try {
            & $said @{ NoiseFilterExcept = 'win-one' } | Should -Be 'win-two'
            & $said @{ NoiseFilter = 'false' } | Should -Be ''
            & $said @{} | Should -Be 'win-one,win-two'
        }
        finally { & (Join-Path $script:Wef 'Install-HyperiWecServer.ps1') -Confirm:$false | Out-Null }
    }

    It 'changes no saved setting under -WhatIf' {
        $saved = { $key = Get-Item -LiteralPath 'HKLM:\SOFTWARE\HyperI\Wec'; try { ($key.GetValueNames() | Sort-Object | ForEach-Object { "$_=$($key.GetValue($_))" }) -join '; ' } finally { $key.Dispose() } }
        $before = & $saved
        $before | Should -Match 'Rules='
        $steps = & (Join-Path $script:Wef 'Install-HyperiWecServer.ps1') -Profiles high -WhatIf
        ($steps | Where-Object { $_.Step -eq 'Subscription hyperi-wef' }).Action | Should -Be 'Would Change'
        & $saved | Should -Be $before
    }

    It 'sets up and checks a collector over WinRM' {
        $noisy = Copy-NoisyWef -To (Join-Path $TestDrive 'remote')
        # A local administrator has no administrator rights over WinRM without it.
        New-ItemProperty -LiteralPath $script:Policy -Name LocalAccountTokenFilterPolicy -Value 1 -Force | Out-Null
        try {
            $steps = @(& (Join-Path $noisy 'Install-HyperiWecServer.ps1') -ComputerName localhost -NoiseFilterExcept win-one -Confirm:$false)
            $steps | Where-Object { $_.Step -eq 'Connect or configure' } | ForEach-Object { $_.Action } | Should -BeNullOrEmpty
            $checks = @(& (Join-Path $noisy 'Test-HyperiWefSetup.ps1') -Stage Collector -ComputerName localhost)
            $checks.Server | Sort-Object -Unique | Should -Be $env:COMPUTERNAME
            $rules = $checks | Where-Object { $_.Check -eq 'Event rules' }
            $rules.Result | Should -Be 'Pass'
            $rules.Detail | Should -BeLike '*noise: win-two.'
        }
        finally {
            Remove-ItemProperty -LiteralPath $script:Policy -Name LocalAccountTokenFilterPolicy
            & (Join-Path $script:Wef 'Install-HyperiWecServer.ps1') -Confirm:$false | Out-Null
        }
    }

    It 'leaves everything else where a subscription will not go' {
        New-NetFirewallRule -Name 'HyperI-WEC-HTTP-In' -DisplayName 'HyperI WEF collector (TCP 5985)' -Direction Inbound -Protocol TCP -LocalPort 5985 -Action Allow -Profile Domain -ErrorAction SilentlyContinue | Out-Null
        Set-Item -Path 'function:wecutil.exe' -Value {
            if ($args[0] -eq 'ds') { & cmd.exe /c exit 5 } else { & "$env:SystemRoot\System32\wecutil.exe" @args }
        }
        Set-Item -Path 'function:Get-WinEvent' -Value { [pscustomobject]@{ RecordCount = 3; LogFilePath = '%SystemRoot%\ForwardedEvents.evtx' } }
        try { $steps = & (Join-Path $script:Wef 'Install-HyperiWecServer.ps1') -Uninstall -Confirm:$false }
        finally { Remove-Item -Path 'function:wecutil.exe', 'function:Get-WinEvent' }
        ($steps | Where-Object { $_.Step -eq 'Forwarded events' }).Action | Should -Be "Unchanged, 3 stay in $env:SystemRoot\ForwardedEvents.evtx"
        ($steps | Where-Object { $_.Step -eq 'Subscription hyperi-wef' }).Action | Should -BeLike 'Failed: wecutil ds exited 5*'
        $steps | Where-Object { $_.Step -notlike 'Subscription *' } | ForEach-Object { $_.Action } | Should -BeLike 'Unchanged, *'
        Get-NetFirewallRule -Name 'HyperI-WEC-HTTP-In' | Should -Not -BeNullOrEmpty
        Test-Path -LiteralPath 'HKLM:\SOFTWARE\HyperI\Wec\Before' | Should -BeTrue
    }

    It 'keeps the old subscriptions where a change fails' {
        $installer = Join-Path $script:Wef 'Install-HyperiWecServer.ps1'
        Set-Item -Path 'function:wecutil.exe' -Value {
            if ($args[0] -eq 'ss') { & cmd.exe /c exit 5 } else { & "$env:SystemRoot\System32\wecutil.exe" @args }
        }
        try { $steps = & $installer -DeliveryMode Normal -Confirm:$false }
        finally { Remove-Item -Path 'function:wecutil.exe' }
        try {
            ($steps | Where-Object { $_.Step -eq 'Subscription hyperi-wef' }).Action | Should -BeLike 'Failed: *'
            ($steps | Where-Object { $_.Step -eq 'Subscription hyperi-wef-urgent' }).Action | Should -BeLike 'Unchanged, as another one failed*'
            @(& wecutil.exe es) | Should -Contain 'hyperi-wef-urgent'
        }
        finally { & $installer -Confirm:$false | Out-Null }
    }

    It 'keeps a subscription that works until the one that replaces it does' {
        $installer = Join-Path $script:Wef 'Install-HyperiWecServer.ps1'
        # No subscription is active here, as this runner has no domain.
        Set-Item -Path 'function:wecutil.exe' -Value {
            if ($args[0] -eq 'gr' -and $args[1] -eq 'hyperi-wef-urgent') { '', 'Subscription: hyperi-wef-urgent', "`tRunTimeStatus: Active", "`tLastError: 0"; return }
            if ($args[0] -eq 'rs') { & cmd.exe /c exit 0; return }
            & "$env:SystemRoot\System32\wecutil.exe" @args
            if ($args[0] -eq 'ss') { & cmd.exe /c exit 15080 }
        }
        # The second time Windows takes the retry, and the new one still isn't active.
        try { $runs = foreach ($run in 1, 2) { , @(& $installer -DeliveryMode Normal -Confirm:$false) } }
        finally { Remove-Item -Path 'function:wecutil.exe' }
        try {
            ($runs[0] | Where-Object { $_.Step -eq 'Subscription hyperi-wef' }).Action | Should -BeLike 'Change, saved but not active*'
            ($runs[1] | Where-Object { $_.Step -eq 'Subscription hyperi-wef' }).Action | Should -Be 'Retry, it was inactive'
            foreach ($steps in $runs) { ($steps | Where-Object { $_.Step -eq 'Subscription hyperi-wef-urgent' }).Action | Should -BeLike 'Unchanged, as another one failed or is not active*' }
            @(& wecutil.exe es) | Should -Contain 'hyperi-wef-urgent'
        }
        finally { & $installer -Confirm:$false | Out-Null }
    }

    It 'takes from a working subscription <What>' -ForEach @(
        @{ What = 'no query before the one that gets it works'; Asked = @{}; Query = 116; Kept = $true; Action = 'Unchanged, as another one failed or is not active*' }
        @{ What = 'what a run leaves out, whatever else is inactive'; Asked = @{ Profiles = 'high'; ScriptBlocks = 'false' }; Query = 118; Kept = $false; Action = 'Change*' }
    ) {
        $installer = Join-Path $script:Wef 'Install-HyperiWecServer.ps1'
        & $installer -Profiles high -Confirm:$false | Out-Null
        $sent = { (& wecutil.exe gs hyperi-wef /f:xml) -join "`n" -match "<Query Id=`"$Query`"" }
        & $sent | Should -BeTrue
        Set-Item -Path 'function:wecutil.exe' -Value {
            if ($args[0] -eq 'gr' -and $args[1] -eq 'hyperi-wef') { '', 'Subscription: hyperi-wef', "`tRunTimeStatus: Active", "`tLastError: 0" }
            else { & "$env:SystemRoot\System32\wecutil.exe" @args }
        }
        try { $steps = & $installer @Asked -Confirm:$false }
        finally { Remove-Item -Path 'function:wecutil.exe' }
        try {
            ($steps | Where-Object { $_.Step -eq 'Subscription hyperi-wef' }).Action | Should -BeLike $Action -Because ($steps | Format-Table Step, Action -AutoSize | Out-String -Width 250)
            & $sent | Should -Be $Kept
        }
        finally { & $installer -Confirm:$false | Out-Null }
    }

    It 'keeps a subscription whole while the one that takes queries from it <What>' -ForEach @(
        @{ What = 'fails'; Code = 5 }
        @{ What = 'is not active'; Code = 15080 }
    ) {
        $installer = Join-Path $script:Wef 'Install-HyperiWecServer.ps1'
        & $installer -DeliveryMode Normal -Confirm:$false | Out-Null
        Set-Item -Path 'function:wecutil.exe' -Value {
            if ($args[0] -eq 'gr' -and $args[1] -eq 'hyperi-wef') { '', 'Subscription: hyperi-wef', "`tRunTimeStatus: Active", "`tLastError: 0" }
            # Server 2025's words for one that never started.
            elseif ($args[0] -eq 'gr') { '', "Subscription: $($args[1])", "`tRunTimeStatus: Active", "`tLastError: 539" }
            elseif ($args[0] -eq 'cs') {
                # Windows saves a subscription it can't start.
                if ($Code -eq 15080) { & "$env:SystemRoot\System32\wecutil.exe" @args | Out-Null }
                & cmd.exe /c exit $Code
            }
            else { & "$env:SystemRoot\System32\wecutil.exe" @args }
        }.GetNewClosure()
        try { $runs = foreach ($run in 1, 2) { , @(& $installer -Confirm:$false) } }
        finally { Remove-Item -Path 'function:wecutil.exe' }
        try {
            foreach ($steps in $runs) { ($steps | Where-Object { $_.Step -eq 'Subscription hyperi-wef' }).Action | Should -BeLike 'Unchanged, as another one failed or is not active*' -Because ($steps | Format-Table Step, Action -AutoSize | Out-String -Width 250) }
            (& wecutil.exe gs hyperi-wef /f:xml) -join "`n" | Should -Match '<!-- urgent -->'
        }
        finally { & $installer -Confirm:$false | Out-Null }
    }

    It 'puts everything back after <What>' -ForEach @(
        @{ What = 'a setup that failed half-way'; Fails = $true }
        @{ What = 'a second setup with WinRM stopped'; Fails = $false }
    ) {
        $installer = Join-Path $script:Wef 'Install-HyperiWecServer.ps1'
        & $installer -Uninstall -Confirm:$false | Out-Null
        $was = Get-CollectorState
        if ($Fails) { Set-Item -Path 'function:Set-WSManQuickConfig' -Value { Microsoft.WSMan.Management\Set-WSManQuickConfig @args; throw 'It broke' } }
        try {
            $steps = & $installer -Confirm:$false
            if ($Fails) { ($steps | Where-Object { $_.Step -eq 'Connect or configure' }).Action | Should -Be 'Failed: It broke' }
            else {
                Stop-Service -Name WinRM -Force
                # No subscription can start here, as this runner has no domain.
                & $installer -Confirm:$false | Where-Object { $_.Action -like 'Failed*' -and $_.Action -notlike 'Failed: wecutil.exe rs * exited 1337*' } | Should -BeNullOrEmpty
                (Get-Service -Name WinRM).Status | Should -Be 'Running'
            }
            $steps = & $installer -Uninstall -Confirm:$false
            $why = $steps | Format-Table Step, Action -AutoSize | Out-String -Width 250
            Get-CollectorState | Should -Be $was -Because $why
            Test-Path -LiteralPath 'HKLM:\SOFTWARE\HyperI\Wec' | Should -BeFalse -Because $why
        }
        finally {
            Remove-Item -Path 'function:Set-WSManQuickConfig' -ErrorAction SilentlyContinue
            & $installer -Confirm:$false | Out-Null
        }
    }

    It 'leaves the ForwardedEvents log off where somebody has turned it off since' {
        $installer = Join-Path $script:Wef 'Install-HyperiWecServer.ps1'
        & $installer -Uninstall -Confirm:$false | Out-Null
        $was = Get-WinEvent -ListLog ForwardedEvents
        & $installer -Confirm:$false | Out-Null
        try {
            & wevtutil.exe set-log ForwardedEvents /enabled:false
            $steps = & $installer -Uninstall -Confirm:$false
            ($steps | Where-Object { $_.Step -eq 'ForwardedEvents log' }).Action | Should -Be 'Unchanged. Somebody has changed it since, so it stays 4096 MB, turned off'
            (Get-WinEvent -ListLog ForwardedEvents).IsEnabled | Should -BeFalse
        }
        finally {
            & wevtutil.exe set-log ForwardedEvents "/enabled:$($was.IsEnabled)" "/maxsize:$($was.MaximumSizeInBytes)"
            & $installer -Confirm:$false | Out-Null
        }
    }

    It 'removes what it made, and puts the rest back once no other subscription is left' {
        $installer = Join-Path $script:Wef 'Install-HyperiWecServer.ps1'
        $other = Join-Path $TestDrive 'other.xml'
        $folder = Join-Path $TestDrive 'written'
        $of = { param($Steps, $Like) $Steps | Where-Object { $_.Step -like $Like } | ForEach-Object { $_.Action } | Sort-Object -Unique }
        & $installer -SubscriptionPath $folder | Out-Null
        [IO.File]::WriteAllText($other, [IO.File]::ReadAllText((Join-Path $folder 'hyperi-wef.xml')).Replace('<SubscriptionId>hyperi-wef<', '<SubscriptionId>hyperi-wef-own<'))
        # Named like ours and not in this script's notes. Saved, and not started, as this runner has no domain.
        & cmd.exe /c "wecutil.exe cs `"$other`" 2>nul"
        New-NetFirewallRule -Name 'HyperI-WEC-HTTP-In' -DisplayName 'HyperI WEF collector (TCP 5985)' -Direction Inbound -Protocol TCP -LocalPort 5985 -Action Allow -Profile Domain -ErrorAction SilentlyContinue | Out-Null
        try {
            $before = @(& wecutil.exe es)
            $before | Should -Contain 'hyperi-wef-own'
            & $of (& $installer -Uninstall -WhatIf) 'Subscription *' | Should -Be 'Would Remove'
            @(& wecutil.exe es) | Should -Be $before
            $steps = & $installer -Uninstall -Confirm:$false
            & $of $steps 'Subscription *' | Should -Be 'Remove'
            & $of $steps 'Collector settings' | Should -BeLike 'Unchanged, as other subscriptions use them (1 left)*'
            @(& wecutil.exe es) | Should -Be 'hyperi-wef-own'
            (Get-Service -Name Wecsvc).Status | Should -Be 'Running'
            # Another subscription still needs the port.
            Get-NetFirewallRule -Name 'HyperI-WEC-HTTP-In' | Should -Not -BeNullOrEmpty
            & wecutil.exe ds hyperi-wef-own
            $steps = & $installer -Uninstall -Confirm:$false
            & $of $steps 'Firewall 5985' | Should -Be 'Remove the rule this script added'
            Get-CollectorState | Should -Be $script:Was -Because ($steps | Format-Table Step, Action -AutoSize | Out-String -Width 250)
            Test-Path -LiteralPath 'HKLM:\SOFTWARE\HyperI\Wec' | Should -BeFalse
            & $of (& $installer -Uninstall -Confirm:$false) 'Subscriptions' | Should -Be 'Unchanged, none there'
        }
        finally {
            & cmd.exe /c 'wecutil.exe ds hyperi-wef-own 2>nul'
            & $installer -Confirm:$false | Out-Null
        }
    }

    It 'leaves what somebody has changed since, and names it' {
        $installer = Join-Path $script:Wef 'Install-HyperiWecServer.ps1'
        $url = 'http://+:5985/wsman/'
        $granted = { [regex]::Match((& netsh.exe http show urlacl "url=$url") -join "`n", 'D:\([^\r\n]*').Value.Trim() }
        $wider = (& $granted) + '(A;;GX;;;BA)'
        try {
            & wevtutil.exe set-log ForwardedEvents /maxsize:209715200
            & netsh.exe http delete urlacl "url=$url" | Out-Null
            & netsh.exe http add urlacl "url=$url" "sddl=$wider" | Out-Null
            New-NetFirewallRule -Name 'site-winrm' -DisplayName 'Site WinRM' -Group '@FirewallAPI.dll,-30267' -Direction Inbound -Protocol TCP -LocalPort 5986 -Action Allow | Out-Null
            $steps = & $installer -Uninstall -Confirm:$false
            $why = $steps | Format-Table Step, Action -AutoSize | Out-String -Width 250
            ($steps | Where-Object { $_.Step -eq 'ForwardedEvents log' }).Action | Should -Be 'Unchanged. Somebody has changed it since, so it stays 200 MB' -Because $why
            ($steps | Where-Object { $_.Step -eq "URL ACL $url" }).Action | Should -Be 'Unchanged. Somebody has changed it since, so it stays' -Because $why
            (Get-WinEvent -ListLog ForwardedEvents).MaximumSizeInBytes | Should -Be 209715200
            & $granted | Should -Be $wider
            "$((Get-NetFirewallRule -Name 'site-winrm').Enabled)" | Should -Be 'True'
        }
        finally {
            Remove-NetFirewallRule -Name 'site-winrm' -ErrorAction SilentlyContinue
            & wevtutil.exe set-log ForwardedEvents /maxsize:20971520
            & netsh.exe http delete urlacl "url=$url" | Out-Null
            & $installer -Confirm:$false | Out-Null
        }
    }

    It 'keeps its notes where Windows will not put a grant back' {
        $installer = Join-Path $script:Wef 'Install-HyperiWecServer.ps1'
        # A grant to WinRM alone is there before the setup, so there is one to put back.
        & $installer -Uninstall -Confirm:$false | Out-Null
        foreach ($url in 'http://+:5985/wsman/', 'https://+:5986/wsman/') {
            & netsh.exe http delete urlacl "url=$url" | Out-Null
            & netsh.exe http add urlacl "url=$url" 'sddl=D:(A;;GX;;;S-1-5-80-569256582-2953403351-2909559716-1301513147-412116970)' | Out-Null
        }
        & $installer -Confirm:$false | Out-Null
        Set-Item -Path 'function:netsh.exe' -Value {
            if ($args[1] -eq 'add') { 'The parameter is incorrect.'; & cmd.exe /c exit 1 } else { & "$env:SystemRoot\System32\netsh.exe" @args }
        }
        try { $steps = & $installer -Uninstall -Confirm:$false }
        finally { Remove-Item -Path 'function:netsh.exe' }
        try {
            ($steps | Where-Object { $_.Step -eq 'URL ACL http://+:5985/wsman/' }).Action | Should -BeLike 'Failed: *The parameter is incorrect.*'
            ($steps | Where-Object { $_.Step -eq 'Saved settings' }).Action | Should -BeLike 'Unchanged, as a setting is left*'
            Test-Path -LiteralPath 'HKLM:\SOFTWARE\HyperI\Wec\Before' | Should -BeTrue
            # The grant was gone and not back, which is no change of somebody's.
            $steps = & $installer -Uninstall -Confirm:$false
            ($steps | Where-Object { $_.Step -eq 'URL ACL http://+:5985/wsman/' }).Action | Should -Be 'Put back'
            (& netsh.exe http show urlacl url=http://+:5985/wsman/) -join "`n" | Should -Match 'S-1-5-80-569256582|WinRM'
            Test-Path -LiteralPath 'HKLM:\SOFTWARE\HyperI\Wec' | Should -BeFalse
        }
        finally {
            Remove-Item -LiteralPath 'HKLM:\SOFTWARE\HyperI\Wec' -Recurse -Force -ErrorAction SilentlyContinue
            foreach ($url in 'http://+:5985/wsman/', 'https://+:5986/wsman/') {
                & netsh.exe http delete urlacl "url=$url" | Out-Null
                & netsh.exe http add urlacl "url=$url" 'sddl=D:(A;;GX;;;S-1-5-80-569256582-2953403351-2909559716-1301513147-412116970)' | Out-Null
            }
            & $installer -Confirm:$false | Out-Null
        }
    }

    It 'keeps its notes where one of its last steps fails, and finishes the next time' {
        $installer = Join-Path $script:Wef 'Install-HyperiWecServer.ps1'
        New-NetFirewallRule -Name 'HyperI-WEC-HTTP-In' -DisplayName 'HyperI WEF collector (TCP 5985)' -Direction Inbound -Protocol TCP -LocalPort 5985 -Action Allow -Profile Domain -ErrorAction SilentlyContinue | Out-Null
        Set-Item -Path 'function:Remove-NetFirewallRule' -Value { throw 'Access is denied.' }
        try { $steps = & $installer -Uninstall -Confirm:$false }
        finally { Remove-Item -Path 'function:Remove-NetFirewallRule' }
        try {
            $steps | Where-Object { $_.Action -eq 'Failed: Access is denied.' } | Should -Not -BeNullOrEmpty -Because ($steps | Format-Table Step, Action -AutoSize | Out-String -Width 250)
            Test-Path -LiteralPath 'HKLM:\SOFTWARE\HyperI\Wec\Before' | Should -BeTrue
            $steps = & $installer -Uninstall -Confirm:$false
            $why = $steps | Format-Table Step, Action -AutoSize | Out-String -Width 250
            $steps | Where-Object { $_.Action -match 'Failed|Somebody' } | Should -BeNullOrEmpty -Because $why
            Get-NetFirewallRule -Name 'HyperI-WEC-HTTP-In' -ErrorAction SilentlyContinue | Should -BeNullOrEmpty -Because $why
            Test-Path -LiteralPath 'HKLM:\SOFTWARE\HyperI\Wec' | Should -BeFalse
        }
        finally { & $installer -Confirm:$false | Out-Null }
    }

    It 'leaves a WinRM listener somebody has added since, with WinRM running' {
        $installer = Join-Path $script:Wef 'Install-HyperiWecServer.ps1'
        $http = { @(Get-ChildItem -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Listener' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -like '*+HTTP' }) }
        & $installer -Uninstall -Confirm:$false | Out-Null
        # A server with no listener of its own.
        $type = (Get-Service -Name WinRM).StartType
        Start-Service -Name WinRM
        Get-WSManInstance -ResourceURI winrm/config/Listener -Enumerate | Where-Object { $_.Transport -eq 'HTTP' } | ForEach-Object { Remove-WSManInstance -ResourceURI winrm/config/Listener -SelectorSet @{ Address = $_.Address; Transport = 'HTTP' } }
        Stop-Service -Name WinRM -Force
        & $installer -Confirm:$false | Out-Null
        New-WSManInstance -ResourceURI winrm/config/Listener -SelectorSet @{ Address = 'IP:127.0.0.1'; Transport = 'HTTP' } -ValueSet @{ Port = '5999' } | Out-Null
        try {
            $steps = & $installer -Uninstall -Confirm:$false
            $why = $steps | Format-Table Step, Action -AutoSize | Out-String -Width 250
            ($steps | Where-Object { $_.Step -eq 'WinRM listener' }).Action | Should -BeLike 'Unchanged. Somebody has added or changed it since*127.0.0.1+HTTP*' -Because $why
            (& $http).PSChildName | Should -Be 'IP:127.0.0.1+HTTP' -Because $why
            (Get-Service -Name WinRM).Status | Should -Be 'Running' -Because $why
        }
        finally {
            Remove-WSManInstance -ResourceURI winrm/config/Listener -SelectorSet @{ Address = 'IP:127.0.0.1'; Transport = 'HTTP' }
            Stop-Service -Name WinRM -Force
            Set-Service -Name WinRM -StartupType $type
            & $installer -Confirm:$false | Out-Null
        }
    }

    It 'undoes a setup that was killed in WinRM quick config, <Name>' -ForEach @(
        @{ Name = 'by a removal'; Again = $false; Second = $false }
        @{ Name = 'by another setup and a removal'; Again = $true; Second = $false }
        @{ Name = 'the second time it ran, by a removal'; Again = $false; Second = $true }
        @{ Name = 'the second time it ran, by another setup and a removal'; Again = $true; Second = $true }
    ) {
        $installer = Join-Path $script:Wef 'Install-HyperiWecServer.ps1'
        & $installer -Uninstall -Confirm:$false | Out-Null
        $was = Get-CollectorState
        $was | Should -Not -Match 'Listener \S+\+HTTP\b'
        $filter = { (Get-Item -Path $script:Policy).GetValue('LocalAccountTokenFilterPolicy') }
        $key = 'HKLM\SOFTWARE\HyperI\Wec'
        $noted = Join-Path $TestDrive 'noted.reg'
        $site = Join-Path $TestDrive 'site.xml'
        $folder = Join-Path $TestDrive 'written-for-site'
        & $installer -SubscriptionPath $folder | Out-Null
        [IO.File]::WriteAllText($site, [IO.File]::ReadAllText((Join-Path $folder 'hyperi-wef.xml')).Replace('<SubscriptionId>hyperi-wef<', '<SubscriptionId>hyperi-wef-own<'))
        try {
            if ($Second) {
                & $installer -Confirm:$false | Out-Null
                # Somebody sets it between the two setups.
                New-ItemProperty -LiteralPath $script:Policy -Name LocalAccountTokenFilterPolicy -Value 1 -Force | Out-Null
                Stop-Service -Name WinRM -Force
            }
            # The setup ends there, and its notes go back to what a power cut would have left.
            Set-Item -Path 'function:Set-WSManQuickConfig' -Value {
                Microsoft.WSMan.Management\Set-WSManQuickConfig @args
                & reg.exe export $key $noted /y | Out-Null
                throw 'Killed'
            }.GetNewClosure()
            try { (& $installer -Confirm:$false | Where-Object { $_.Step -eq 'Connect or configure' }).Action | Should -Be 'Failed: Killed' }
            finally { Remove-Item -Path 'function:Set-WSManQuickConfig' }
            & reg.exe delete $key /f | Out-Null
            & cmd.exe /c "reg.exe import `"$noted`" 2>nul"
            New-ItemProperty -LiteralPath $script:Policy -Name LocalAccountTokenFilterPolicy -Value 1 -Force | Out-Null
            if ($Again) {
                (& $installer -Confirm:$false | Where-Object { $_.Step -eq 'WinRM listener' }).Action | Should -BeLike 'Start WinRM*'
                & $filter | Should -Be $(if ($Second) { 1 })
                Test-Path -LiteralPath 'HKLM:\SOFTWARE\HyperI\Wec\Quick config' | Should -BeFalse
                (Get-Item -LiteralPath 'HKLM:\SOFTWARE\HyperI\Wec\After').GetValue('WinRM listener') | Should -BeLike '*+HTTP *'
            }
            else {
                # A site's subscription keeps the collector's settings, and not this one.
                & cmd.exe /c "wecutil.exe cs `"$site`" 2>nul"
                try { & $installer -Uninstall -Confirm:$false | Out-Null } finally { & wecutil.exe ds hyperi-wef-own }
                & $filter | Should -Be $(if ($Second) { 1 })
                New-ItemProperty -LiteralPath $script:Policy -Name LocalAccountTokenFilterPolicy -Value 1 -Force | Out-Null
            }
            $steps = & $installer -Uninstall -Confirm:$false
            Get-CollectorState | Should -Be $was -Because ($steps | Format-Table Step, Action -AutoSize | Out-String -Width 250)
            # Somebody's change since the first removal stays.
            & $filter | Should -Be $(if ($Second -or -not $Again) { 1 })
        }
        finally {
            Remove-ItemProperty -LiteralPath $script:Policy -Name LocalAccountTokenFilterPolicy -ErrorAction SilentlyContinue
            & $installer -Confirm:$false | Out-Null
        }
    }

    It 'removes itself over WinRM, and stops WinRM once the results are back' {
        $installer = Join-Path $script:Wef 'Install-HyperiWecServer.ps1'
        New-ItemProperty -LiteralPath $script:Policy -Name LocalAccountTokenFilterPolicy -Value 1 -Force | Out-Null
        try {
            $steps = @(& $installer -Uninstall -ComputerName localhost -Confirm:$false)
            $why = $steps | Format-Table Step, Action -AutoSize | Out-String -Width 250
            $steps | Where-Object { $_.Action -like 'Failed*' } | Should -BeNullOrEmpty -Because $why
            $steps.Step | Should -Contain 'Saved settings' -Because $why
            # The notes go last.
            for ($i = 0; $i -lt 180 -and (Test-Path -LiteralPath 'HKLM:\SOFTWARE\HyperI\Wec'); $i++) { Start-Sleep -Seconds 1 }
            Test-Path -LiteralPath 'HKLM:\SOFTWARE\HyperI\Wec' | Should -BeFalse -Because $why
            (Get-Service -Name WinRM).Status | Should -Be 'Stopped' -Because $why
        }
        finally {
            Remove-ItemProperty -LiteralPath $script:Policy -Name LocalAccountTokenFilterPolicy
            & $installer -Confirm:$false | Out-Null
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
        $files = 'hyperi-wef-medium.xml', 'hyperi-wef-ad-ds.xml', 'hyperi-wef-dns-server.xml' | ForEach-Object { Get-Content -LiteralPath (Join-Path $script:Wef $_) -Raw }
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

    It 'reports <Result> for a subscription that is <Status> with error <Code>' -ForEach @(
        @{ Status = 'Active'; Code = 0; Result = 'Pass' }
        @{ Status = 'Active'; Code = 539; Result = 'Fail' }
        @{ Status = 'Inactive'; Code = 50; Result = 'Fail' }
    ) {
        Set-Item -Path 'function:wecutil.exe' -Value {
            if ($args[0] -eq 'gr') { '', "Subscription: $($args[1])", "`tRunTimeStatus: $Status", "`tLastError: $Code", "`tEventSources:" } else { & "$env:SystemRoot\System32\wecutil.exe" @args }
        }.GetNewClosure()
        try { $checks = @(& (Join-Path $script:Wef 'Test-HyperiWefSetup.ps1') -Stage Collector | Where-Object { $_.Check -like 'Subscription hyperi-wef*' }) }
        finally { Remove-Item -Path 'function:wecutil.exe' }
        $checks.Result | Sort-Object -Unique | Should -Be $Result
        if ($Code) { $checks[0].Detail | Should -BeLike "RunTimeStatus: $Status, LastError: $Code.*" }
    }

    It 'passes no subscription on a computer outside a domain, where none can start' {
        $checks = @(& (Join-Path $script:Wef 'Test-HyperiWefSetup.ps1') -Stage Collector | Where-Object { $_.Check -like 'Subscription hyperi-wef*' })
        $checks.Result | Sort-Object -Unique | Should -Be 'Fail'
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

Describe 'Set-HyperiWefHost' {
    BeforeAll {
        $script:HostScript = Join-Path $script:Wef 'Set-HyperiWefHost.ps1'
        # Sysmon.Tests.ps1 checks Sysmon's log, which goes when Sysmon does. DNS-Client logs every lookup, so it stays off.
        $script:Read = ([xml](Get-Content -LiteralPath (Join-Path $script:Wef 'hyperi-wef-high.xml') -Raw)).SelectNodes('//Select/@Path').Value | Sort-Object -Unique | Where-Object { $_ -ne 'Microsoft-Windows-Sysmon/Operational' }
        function Get-LogState {
            # A Defender platform update takes its log away for about a second.
            $names = @(@($script:Read) + 'Microsoft-Windows-SMBServer/Audit' | Sort-Object -Unique)
            for ($try = 0; $try -lt 30; $try++) {
                $logs = @(Get-WinEvent -ListLog $names -ErrorAction SilentlyContinue)
                if ($logs.Count -eq $names.Count) { break }
                Start-Sleep -Seconds 1
            }
            $logs | Sort-Object -Property LogName | ForEach-Object { "$($_.LogName) $($_.IsEnabled) $($_.MaximumSizeInBytes) $($_.SecurityDescriptor)" }
        }
        function Get-Reader { & net.exe localgroup 'Event Log Readers' | Where-Object { $_ -like '*NETWORK SERVICE' } }
        for ($try = 0; $try -lt 30; $try++) {
            $script:Logs = @(Get-WinEvent -ListLog $script:Read -ErrorAction SilentlyContinue)
            if ($script:Logs.Count -eq @($script:Read).Count) { break }
            Start-Sleep -Seconds 1
        }
        # Known sizes to start from, as a runner's image can have larger logs, and a log that holds more than its old size keeps the new one.
        & wevtutil.exe clear-log Security
        & wevtutil.exe clear-log Microsoft-Windows-PowerShell/Operational
        & wevtutil.exe set-log Security /maxsize:20971520
        & wevtutil.exe set-log Microsoft-Windows-PowerShell/Operational /maxsize:15728640
        $script:Was = Get-LogState
        $script:First = @(& $script:HostScript -SecurityLogSizeMB 192 -PowerShellLogSizeMB 64)
        $script:Set = Get-LogState
    }

    It 'names logs that Windows has' {
        $script:Read | Where-Object { $_ -notin $script:Logs.LogName } | Should -BeNullOrEmpty
    }

    It 'turns on and opens every log a level selects' {
        $script:First.Action | Should -Contain 'Updated'
        $now = Get-WinEvent -ListLog $script:Read -ErrorAction SilentlyContinue
        $now | Where-Object { -not $_.IsEnabled -and $_.LogName -ne 'Microsoft-Windows-DNS-Client/Operational' } | ForEach-Object { $_.LogName } | Should -BeNullOrEmpty
        $now | Where-Object { $_.SecurityDescriptor -notmatch '\(A;[^;]*;0x[0-9a-f]*[13579bdf];[^;]*;[^;]*;(ER|S-1-5-32-573)\)' } | ForEach-Object { "$($_.LogName) $($_.SecurityDescriptor)" } | Should -BeNullOrEmpty
        (Get-WinEvent -ListLog Microsoft-Windows-PowerShell/Operational).MaximumSizeInBytes | Should -Be 64MB
        (Get-WinEvent -ListLog Security).MaximumSizeInBytes | Should -Be 192MB
    }

    It 'never makes the Security log smaller' {
        & wevtutil.exe set-log Security /maxsize:314572800
        try {
            ((& $script:HostScript -SecurityLogSizeMB 192 -PowerShellLogSizeMB 64) | Where-Object { $_.Step -like 'Security *' }).Action | Should -Be 'Unchanged'
            (Get-WinEvent -ListLog Security).MaximumSizeInBytes | Should -Be 300MB
        }
        finally { & wevtutil.exe set-log Security /maxsize:201326592 }
    }

    It 'changes nothing back while a policy has the host forward' {
        $policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager'
        New-Item -Path $policy -Force | Out-Null
        try {
            New-ItemProperty -LiteralPath $policy -Name 1 -Value 'Server=http://a:5985/wsman/SubscriptionManager/WEC,Refresh=60' | Out-Null
            (& $script:HostScript -Uninstall).Step | Should -Be 'Forwarding'
        }
        finally { Remove-Item -LiteralPath $policy -Force }
        Get-LogState | Should -Be $script:Set
    }

    It 'turns on and opens no log that no list reads' {
        $lists = Get-ChildItem -LiteralPath $script:Wef -Filter 'hyperi-wef-*.xml' | ForEach-Object { ([xml](Get-Content -LiteralPath $_.FullName -Raw)).SelectNodes('//Select/@Path').Value }
        $script:First | ForEach-Object { ($_.Step -split ' ')[0] } | Where-Object { $_ -notin $lists } | Should -BeNullOrEmpty
    }

    It 'changes nothing the second time' {
        (& $script:HostScript -SecurityLogSizeMB 192 -PowerShellLogSizeMB 64).Action | Sort-Object -Unique | Should -Be 'Unchanged'
        Get-LogState | Should -Be $script:Set
    }

    It 'puts the size back when script blocks go, and takes another size from the first one' {
        $size = { (Get-WinEvent -ListLog Microsoft-Windows-PowerShell/Operational).MaximumSizeInBytes }
        & $script:HostScript -SecurityLogSizeMB 192 | Out-Null
        & $size | Should -Be ([regex]::Match(($script:Was -join "`n"), 'PowerShell/Operational \S+ (\d+)').Groups[1].Value)
        & $script:HostScript -SecurityLogSizeMB 192 -PowerShellLogSizeMB 96 | Out-Null
        & $size | Should -Be 96MB
        & $script:HostScript -SecurityLogSizeMB 192 -PowerShellLogSizeMB 64 | Out-Null
        & $size | Should -Be 64MB
    }

    It 'puts a host back, and leaves what somebody changed since' {
        & net.exe localgroup 'Event Log Readers' 'NT AUTHORITY\NETWORK SERVICE' /add 2>&1 | Out-Null
        Get-Reader | Should -Not -BeNullOrEmpty
        & $script:HostScript -Uninstall -WhatIf | Out-Null
        Get-LogState | Should -Be $script:Set
        # By hand, to what it was before, and a size of the site's own.
        & wevtutil.exe set-log Microsoft-Windows-LSA/Operational /enabled:false
        & wevtutil.exe set-log Microsoft-Windows-PowerShell/Operational /maxsize:134217728
        $done = & $script:HostScript -Uninstall
        ($done | Where-Object { $_.Action -eq 'Forgotten' }).Step | Sort-Object | Should -Be 'Microsoft-Windows-LSA/Operational IsEnabled', 'Microsoft-Windows-PowerShell/Operational MaximumSizeInBytes'
        (Get-WinEvent -ListLog Microsoft-Windows-PowerShell/Operational).MaximumSizeInBytes | Should -Be 128MB
        $first = [regex]::Match(($script:Was -join "`n"), 'PowerShell/Operational \S+ (\d+)').Groups[1].Value
        & wevtutil.exe set-log Microsoft-Windows-PowerShell/Operational "/maxsize:$first"
        Get-LogState | Should -Be $script:Was
        Get-Reader | Should -BeNullOrEmpty
        Test-Path -LiteralPath 'HKLM:\SOFTWARE\HyperI\WefHost' | Should -BeFalse
        (& $script:HostScript -Uninstall).Action | Should -Be 'NotInstalled'
    }

    It 'puts back what the policy set on a host that never restarted under it' {
        & $script:HostScript -Uninstall | Out-Null
        & net.exe localgroup 'Event Log Readers' 'NT AUTHORITY\NETWORK SERVICE' /add 2>&1 | Out-Null
        New-Item -Path 'HKLM:\SOFTWARE\HyperI\WefPolicy' -Force | New-ItemProperty -Name Applied -Value 1 -PropertyType DWord | Out-Null
        & $script:HostScript -Uninstall -WhatIf | Out-Null
        Get-Reader | Should -Not -BeNullOrEmpty
        (& $script:HostScript -Uninstall).Action | Should -Contain 'Restored'
        Get-Reader | Should -BeNullOrEmpty
        Get-LogState | Should -Be $script:Was
        Test-Path -LiteralPath 'HKLM:\SOFTWARE\HyperI\WefPolicy' | Should -BeFalse
        (& $script:HostScript -Uninstall).Action | Should -Be 'NotInstalled'
    }
}

Describe 'Audit policy' {
    It 'names each subcategory by its GUID' {
        $known = @{}
        & auditpol.exe /list /subcategory:* /v /r | ConvertFrom-Csv | ForEach-Object {
            $values = @($_.PSObject.Properties.Value)
            $known["$($values[1])".Trim()] = "$($values[0])".Trim()
        }
        $rows = 'hyperi-windows-audit-policy.csv', 'hyperi-windows-audit-policy-compliance.csv', 'hyperi-windows-audit-policy-files.csv' | ForEach-Object { Import-Csv -LiteralPath (Join-Path $script:Wef $_) }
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

Describe 'New-HyperiCollectorIdentity' {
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
                sAMAccountName = 'svc-wec'; DistinguishedName = 'CN=svc-wec,DC=example,DC=com'; Names = @(); Description = "$($script:Mark)svc-wec"; Enabled = $true; LockedOut = $false
                servicePrincipalName = @('http/wec.example.com'); userPrincipalName = $null; MemberOf = @(); PasswordNeverExpires = $true; PasswordNotRequired = $false; AccountNotDelegated = $true
                TrustedForDelegation = $false; TrustedToAuthForDelegation = $false; 'msDS-AllowedToDelegateTo' = @(); 'msDS-SupportedEncryptionTypes' = 16; pwdLastSet = 134112345678901234
            }
            foreach ($key in $With.Keys) { $made[$key] = $With[$key] }
            [pscustomobject]$made
        }
    }

    BeforeEach {
        # Stand-ins for the ActiveDirectory module. They keep one account and every call.
        $ad = @{ Account = $null; Owners = @(); Quota = 10; Calls = @(); Password = $null; Fail = ''; Controllers = @('dc1.example.com'); Behind = ''; Down = ''; Policy = ''; Linked = @(); Other = $null; Set = @{}; Crypto = '' }
        $script:File = Join-Path $TestDrive ([guid]::NewGuid().ToString('N') + '.password')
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
            'Get-ADDomain'             = { [pscustomobject]@{ LinkedGroupPolicyObjects = $ad.Linked; PDCEmulator = 'dc1.example.com'; DNSRoot = 'example.com'; DistinguishedName = 'DC=example,DC=com'; NetBIOSName = 'EXAMPLE' } }
            'Get-ADDomainController'   = { foreach ($name in $(if ($args -contains '-Discover') { $ad.Controllers[0] } else { $ad.Controllers })) { [pscustomobject]@{ HostName = $name } } }
            'Get-Content'              = {
                $text = if ($args[1] -like '*{31B2F340-*') { $ad.Policy } else { $ad.Other }
                if ($null -eq $text) { throw (New-Object Management.Automation.ItemNotFoundException 'Cannot find path') }
                $text
            }
            'Get-ADObject'             = { if ($args -contains '-LDAPFilter') { $ad.Owners } else { [pscustomobject]@{ 'ms-DS-MachineAccountQuota' = $ad.Quota } } }
            'Get-ADUser'               = {
                if ($args[1] -eq $ad.Down) { throw 'The server is not operational' }
                # One tick apart, which a floating point number can't tell.
                if ($args[1] -eq $ad.Behind) { [pscustomobject]@{ pwdLastSet = $ad.Account.pwdLastSet - 1 } } else { $ad.Account }
            }
            'New-ADUser'               = {
                $said = & $note 'New-ADUser' $args
                $ad.Account = [pscustomobject]@{ sAMAccountName = $said.SamAccountName; DistinguishedName = "CN=$($said.Name),$($said.Path)"; Said = $said; Names = @(); servicePrincipalName = @(); Enabled = $said.Enabled; Description = $said.Description }
                $ad.Account
            }
            'Set-ADAccountPassword'    = { $ad.Password = (& $note 'Set-ADAccountPassword' $args).NewPassword }
            'Set-ADUser'               = { $said = & $note 'Set-ADUser' $args; foreach ($key in $said.Keys) { $ad.Set[$key] = $said[$key] }; if ($said.ServicePrincipalNames) { $ad.Account.Names += $said.ServicePrincipalNames.Add }; if ($said.Description) { $ad.Account.Description = $said.Description } }
            'Enable-ADAccount'         = { & $note 'Enable-ADAccount' $args | Out-Null; $ad.Account.Enabled = $true }
            'Remove-ADUser'            = { & $note 'Remove-ADUser' $args | Out-Null; $ad.Account = $null }
            'ktpass.exe'               = { & $note 'ktpass.exe' $args | Out-Null }
            'Resolve-DnsName'          = { [pscustomobject]@{ Type = 'A' } }
            # klist's labels are in the host's language.
            'klist.exe'                = { "A ticket to http/wec.example.com has been retrieved successfully.`n#0>`tClient: admin @ EXAMPLE.COM`n`tServer: krbtgt/EXAMPLE.COM @ EXAMPLE.COM`n`tTyp: RC4`n#1>`tClient: admin @ EXAMPLE.COM`n`tServer: http/wec.example.com @ EXAMPLE.COM`n`tTyp: AES-256-CTS-HMAC-SHA1-96`n`tSchluessel: RC4" }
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
        $result = & $script:Identity -CollectorFqdn 'Wec.Example.com', 'wec2.example.com', 'wec.example.com' -AccountName 'svc-wec' -PasswordFile $script:File -Confirm:$false
        $secret = [IO.File]::ReadAllText($script:File)
        $secret | Should -MatchExactly '\A[A-Za-z0-9]{64}\z'
        Get-Plain $ad.Password | Should -BeExactly $secret
        $ad.Calls | Should -Be 'New-ADUser', 'Set-ADAccountPassword', 'Set-ADUser', 'Enable-ADAccount'
        $ad.Account.Names | Should -Be 'http/wec.example.com', 'http/wec2.example.com'
        $ad.Account.Description | Should -BeExactly "$($script:Mark)svc-wec"
        $ad.Account.Said.PasswordNeverExpires | Should -BeTrue
        $ad.Account.Said.Enabled | Should -BeFalse
        $ad.Account.Said.KerberosEncryptionType | Should -Be 'AES256'
        $ad.Account.Said.AccountNotDelegated | Should -BeTrue
        $ad.Set.PasswordNotRequired | Should -BeExactly $false
        $ad.Account.Said.Keys | Should -Not -Contain 'UserPrincipalName'
        $result.Realm, $result.Account, $result.Salt, $result.Hosts | Should -BeExactly 'EXAMPLE.COM', 'svc-wec', 'EXAMPLE.COMsvc-wec', '*.example.com'
        $result.CheckValue | Should -Be (Get-CheckValue -Key (Get-KerberosKey -Secret $secret -Salt 'EXAMPLE.COMsvc-wec'))
        $result.Note | Should -BeLike 'Keep CheckValue*'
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
        @{ What = 'the account has a keytab'; Before = { $ad.Account = Get-Made @{ Description = 'Kerberos identity of the event collector wec.example.com' } }; Said = '*has a keytab*-Uninstall*' }
        @{ What = 'another account has the name'; Before = { $ad.Owners = @([pscustomobject]@{ sAMAccountName = 'other'; DistinguishedName = 'CN=other' }) }; Said = '*already registered to CN=other*' }
        @{ What = 'an account in another domain has the name'; Before = { Set-Item -Path 'function:Get-ADObject' -Value { if ($args -contains '-SearchBase') { [pscustomobject]@{ sAMAccountName = 'other'; DistinguishedName = 'CN=other,DC=child' } } } }; Said = '*already registered to CN=other,DC=child*' }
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

    It 'gives the first error where the account can not be deleted either' {
        $ad.Fail = 'Set-ADUser'
        Set-Item -Path 'function:Remove-ADUser' -Value { throw 'Access is denied' }
        { & $script:Identity -CollectorFqdn 'wec.example.com' -PasswordFile $script:File -Confirm:$false -WarningVariable said -WarningAction SilentlyContinue } | Should -Throw '*Set-ADUser failed*'
        Test-Path -LiteralPath $script:File | Should -BeFalse
    }

    It 'makes no account where the salt is too short for a key' {
        Set-Item -Path 'function:Get-ADDomain' -Value { [pscustomobject]@{ PDCEmulator = 'dc1.ad.io'; DNSRoot = 'ad.io'; DistinguishedName = 'DC=ad,DC=io'; NetBIOSName = 'AD' } }
        { & $script:Identity -CollectorFqdn 'wec.ad.io' -AccountName 'w1' -PasswordFile $script:File -Confirm:$false } | Should -Throw
        $ad.Calls | Should -BeNullOrEmpty
        Test-Path -LiteralPath $script:File | Should -BeFalse
    }

    It 'previews under -WhatIf and changes nothing' {
        $result = & $script:Identity -CollectorFqdn 'wec.example.com' -PasswordFile $script:File -WhatIf
        $result.CheckValue | Should -BeNullOrEmpty
        $ad.Calls | Should -BeNullOrEmpty
        Test-Path -LiteralPath $script:File | Should -BeFalse
    }

    It 'writes a new password first, and sets it with -Apply' {
        # Renamed since, so the new password's salt has the new name.
        $ad.Account = Get-Made @{ Description = "$($script:Mark)svc-old" }
        $new = & $script:Identity -Rotate -AccountName 'svc-wec' -PasswordFile $script:File -Confirm:$false
        (& $script:Identity -Rotate -Apply -AccountName 'svc-wec' -PasswordFile $script:File -WhatIf).CheckValue | Should -BeNullOrEmpty
        $ad.Calls | Should -BeNullOrEmpty
        $set = & $script:Identity -Rotate -Apply -AccountName 'svc-wec' -PasswordFile $script:File -Confirm:$false
        Get-Plain $ad.Password | Should -BeExactly ([IO.File]::ReadAllText($script:File))
        $set.CheckValue | Should -Be $new.CheckValue
        $ad.Account.Description | Should -BeExactly "$($script:Mark)svc-wec"
        $set.Names | Should -Be 'http/wec.example.com'
    }

    It 'refuses to set a password where <What>' -ForEach @(
        @{ What = 'others can open the file'; Before = { $ad.Account = Get-Made; Write-SecretFile -Path $script:File -Text ('a' * 64); & icacls.exe $script:File /grant '*S-1-5-32-545:R' | Out-Null }; Said = '*more than administrators*' }
        @{ What = 'the file has no access list, so anyone can open it'; Before = { $ad.Account = Get-Made; Write-SecretFile -Path $script:File -Text ('a' * 64); $open = New-Object Security.AccessControl.FileSecurity; $open.SetSecurityDescriptorSddlForm('O:BAG:SYD:NO_ACCESS_CONTROL'); Set-Acl -LiteralPath $script:File -AclObject $open }; Said = '*more than administrators*' }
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
        @{ What = 'this script did not make'; With = @{ Description = 'SQL Server' }; Said = "*didn't make it*Set-ADUser svc-wec -Description 'Kerberos identity of the event collector wec.example.com'*" }
        @{ What = 'another collector uses'; With = @{ Description = 'Kerberos identity of the event collector other.example.com' }; Said = '*is for the collector other.example.com*' }
        @{ What = 'in a group'; With = @{ Description = 'Kerberos identity of the event collector wec.example.com'; MemberOf = @('CN=Backup') }; Said = '*the group CN=Backup*' }
    ) {
        $ad.Account = Get-Made $With
        { & $script:Identity -CollectorFqdn 'wec.example.com' -AccountName 'svc-wec' -KeytabPath $script:File -Confirm:$false } | Should -Throw $Said
        $ad.Calls | Should -BeNullOrEmpty
    }

    It 'previews a first keytab under -WhatIf and changes nothing' {
        $result = & $script:Identity -CollectorFqdn 'Wec.Example.com' -KeytabPath $script:File -WhatIf
        $result.Principal | Should -BeExactly 'host/wec.example.com@EXAMPLE.COM'
        $result.Spns | Should -BeExactly 'host/wec.example.com', 'http/wec.example.com'
        $ad.Calls | Should -BeNullOrEmpty
        Test-Path -LiteralPath $script:File | Should -BeFalse
    }

    It 'writes a keytab only administrators can open, for <What>' -ForEach @(
        @{ What = 'a new account'; Before = {}; Calls = 'New-ADUser', 'Set-ADUser', 'ktpass.exe', 'Set-ADUser' }
        @{ What = 'an account it made before'; Before = { $ad.Account = Get-Made @{ Description = 'Kerberos identity of the event collector wec.example.com'; servicePrincipalName = @('host/wec.example.com') } }; Calls = 'Set-ADUser', 'ktpass.exe', 'Set-ADUser' }
    ) {
        . $Before
        Set-Content -LiteralPath $script:File -Value 'the old one'
        Set-Item -Path 'function:ktpass.exe' -Value {
            $ad.Calls += 'ktpass.exe'
            $ad.Crypto = $args[[array]::IndexOf($args, '/crypto') + 1]
            [IO.File]::WriteAllText($args[[array]::IndexOf($args, '/out') + 1], 'the new one')
            cmd.exe /c 'exit 0'
            "keylength 32 (0x$('ab' * 32))"
        }
        $result = & $script:Identity -CollectorFqdn 'wec.example.com' -AccountName 'svc-wec' -KeytabPath $script:File -Confirm:$false
        $ad.Calls | Should -Be $Calls
        # The account may use the one encryption type its keytab has a key for.
        $ad.Crypto | Should -Be 'AES256-SHA1'
        $ad.Set.KerberosEncryptionType | Should -Be 'AES256'
        $ad.Set.ServicePrincipalNames.Add | Should -Be 'http/wec.example.com'
        [IO.File]::ReadAllText($script:File) | Should -Be 'the new one'
        (Get-Acl -LiteralPath $script:File).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]).IdentityReference.Value | Sort-Object | Should -Be 'S-1-5-18', 'S-1-5-32-544'
        $result | Out-String -Width 500 | Should -Not -Match 'abab'
        Get-ChildItem -LiteralPath (Split-Path $script:File) -Filter '.hyperi-keytab-*' -Force | Should -BeNullOrEmpty
    }

    It 'makes no account where ktpass is missing' {
        Set-Item -Path 'function:Get-Command' -Value { if ($args -notcontains 'ktpass.exe') { 'found' } }
        { & $script:Identity -CollectorFqdn 'wec.example.com' -KeytabPath $script:File -Confirm:$false } | Should -Throw '*needs ktpass.exe*'
        (& $script:Identity -CollectorFqdn 'wec.example.com' -PasswordFile $script:File -WhatIf).Realm | Should -Be 'EXAMPLE.COM' -Because 'a password needs no ktpass'
        $ad.Calls | Should -BeNullOrEmpty
    }

    It 'never shows the key ktpass prints' {
        $ad.Account = Get-Made @{ Description = 'Kerberos identity of the event collector wec.example.com' }
        # ktpass's own line for the key, from a run that fails after it.
        Set-Item -Path 'function:ktpass.exe' -Value { "keylength 32 (0x$('ab' * 32))"; 'Failed to set the password'; cmd.exe /c 'exit 1' }
        $problem = $null
        try { & $script:Identity -CollectorFqdn 'wec.example.com' -AccountName 'svc-wec' -KeytabPath $script:File -Confirm:$false }
        catch { $problem = $_.Exception.Message }
        $problem | Should -BeLike 'ktpass exited 1*(key)*Failed to set the password*'
        $problem | Should -Not -Match 'abab'
    }

    It 'takes no -<Parameter> that is <What>' -ForEach @(
        @{ Parameter = 'PasswordFile'; What = 'on another computer'; Given = { '\\server.invalid\share\wec.password' }; Said = '*on another computer*' }
        @{ Parameter = 'KeytabPath'; What = 'on another computer'; Given = { '\\server.invalid\share\wec.keytab' }; Said = '*on another computer*' }
        @{ Parameter = 'KeytabPath'; What = 'a folder'; Given = { $TestDrive }; Said = '*is a folder*' }
    ) {
        $asked = @{ $Parameter = "$(& $Given)" }
        { & $script:Identity -CollectorFqdn 'wec.example.com' @asked -Confirm:$false } | Should -Throw $Said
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
            $file = Join-Path $mount 'wec.password'
            { Write-SecretFile -Path $file -Text ('a' * 64) } | Should -Throw '*keeps no file permissions*'
            { & $script:Identity -CollectorFqdn 'wec.example.com' -KeytabPath $file -Confirm:$false } | Should -Throw '*keeps no file permissions*'
            $ad.Calls | Should -BeNullOrEmpty
            Get-ChildItem -LiteralPath $mount -Filter 'wec*' | Should -BeNullOrEmpty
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

    It 'warns of a collector with no A record, with <Parameter>' -ForEach @(
        @{ Parameter = 'PasswordFile' }
        @{ Parameter = 'KeytabPath' }
    ) {
        Set-Item -Path 'function:Resolve-DnsName' -Value { [pscustomobject]@{ Type = 'SOA' } }
        $asked = @{ $Parameter = $script:File }
        & $script:Identity -CollectorFqdn 'wec.example.com' @asked -WhatIf -WarningVariable said -WarningAction SilentlyContinue | Out-Null
        $said | Should -BeLike 'wec.example.com has no A record*'
    }

    It 'passes a sound account, and changes nothing' {
        $ad.Account = Get-Made
        $ad.Quota = 0
        $result = & $script:Identity -Check -CollectorFqdn 'wec.example.com' -AccountName 'svc-wec'
        @($result | Where-Object { $_.Result -ne 'Pass' }) | Should -BeNullOrEmpty -Because ($result | Out-String -Width 250)
        $ad.Calls | Should -BeNullOrEmpty
    }

    It 'says the old password can go in <Minutes> minutes where tickets last <Life>' -ForEach @(
        @{ Life = 'as long as Windows'' default'; Policy = "[System Access]`nMinimumPasswordAge = 1"; Other = $null; Minutes = 605 }
        @{ Life = 'as long as Windows'' default, and another policy says less'; Policy = "[System Access]"; Other = "[Kerberos Policy]`nMaxServiceAge = 120"; Minutes = 605 }
        @{ Life = 'two hours'; Policy = "[Kerberos Policy]`nMaxTicketAge = 10`nMaxServiceAge = 120"; Other = "[System Access]"; Minutes = 125 }
        @{ Life = 'five hours by another policy'; Policy = "[Kerberos Policy]`nMaxServiceAge = 120"; Other = "[Kerberos Policy]`nMaxServiceAge = 300"; Minutes = 305 }
    ) {
        $ad.Account = Get-Made
        $ad.Controllers = 'dc1.example.com', 'dc2.example.com'
        $ad.Policy = $Policy
        $ad.Other = $Other
        $ad.Linked = 'CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=example,DC=com', 'CN={0F2A7C11-4E0B-4B57-9A5E-2D0C5B1E7F31},CN=Policies,CN=System,DC=example,DC=com'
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
        @{ What = 'has it'; Set = 'Behind'; To = 'dc2.example.com'; Said = '*dc2.example.com not on the newest password*' }
        @{ What = 'does not answer'; Set = 'Down'; To = 'dc2.example.com'; Said = "*dc2.example.com (The server is not operational)*" }
        @{ What = 'gives tickets that never expire'; Set = 'Policy'; To = "[Kerberos Policy]`nMaxServiceAge = 0"; Said = '*for ever*until every host has restarted*' }
        @{ What = 'has a policy that can not be read'; Set = 'Policy'; To = $null; Said = "*can't be read*until every host has restarted*" }
    ) {
        $ad.Account = Get-Made
        $ad.Controllers = 'dc1.example.com', 'dc2.example.com'
        $ad[$Set] = $To
        $check = & $script:Identity -Check -CollectorFqdn 'wec.example.com' -AccountName 'svc-wec' | Where-Object { $_.Check -eq 'Password copies' }
        $check.Result | Should -Be 'Warn'
        $check.Detail | Should -BeLike $Said
        $check.Detail | Should -Not -Match 'can go at'
    }

    It 'checks a name given twice once' {
        $ad.Account = Get-Made
        @(& $script:Identity -Check -CollectorFqdn 'wec.example.com', 'WEC.example.com' -AccountName 'svc-wec' | Where-Object { $_.Check -like 'DNS *' }).Count | Should -Be 1
    }

    It 'gives both faults of a password that may be empty and expires' {
        $ad.Account = Get-Made @{ PasswordNotRequired = $true; PasswordNeverExpires = $false }
        @(& $script:Identity -Check -CollectorFqdn 'wec.example.com' -AccountName 'svc-wec' | Where-Object { $_.Check -eq 'Password' }).Result | Should -Be 'Warn', 'Warn'
    }

    It 'finds <What>' -ForEach @(
        @{ What = 'a weaker encryption type'; With = @{ 'msDS-SupportedEncryptionTypes' = 24 }; Check = 'Encryption'; Expected = 'Fail' }
        @{ What = 'an account that may have no password'; With = @{ PasswordNotRequired = $true }; Check = 'Password'; Expected = 'Warn' }
        @{ What = 'a disabled account'; With = @{ Enabled = $false }; Check = 'Account'; Expected = 'Fail' }
        @{ What = 'a locked account'; With = @{ LockedOut = $true }; Check = 'Account'; Expected = 'Fail' }
        @{ What = 'a password that expires'; With = @{ PasswordNeverExpires = $false }; Check = 'Password'; Expected = 'Warn' }
        @{ What = 'delegation'; With = @{ TrustedForDelegation = $true }; Check = 'Rights'; Expected = 'Warn' }
        @{ What = 'a name another account has too'; With = @{}; Owners = @([pscustomobject]@{ sAMAccountName = 'other'; DistinguishedName = 'CN=other' }); Check = 'Name http/wec.example.com'; Expected = 'Fail' }
        @{ What = 'a collector with no A record'; With = @{}; Records = 'SOA'; Check = 'DNS wec.example.com'; Expected = 'Fail' }
        @{ What = 'a collector that is a CNAME'; With = @{}; Records = 'CNAME', 'A'; Check = 'DNS wec.example.com'; Expected = 'Warn' }
        @{ What = 'no ticket'; With = @{}; Klist = 'Error calling API LsaCallAuthenticationPackage'; Check = 'Ticket http/wec.example.com'; Expected = 'Fail' }
        @{ What = 'a name that is missing'; With = @{ servicePrincipalName = @() }; Check = 'Name http/wec.example.com'; Expected = 'Fail' }
        @{ What = 'a userPrincipalName'; With = @{ userPrincipalName = 'a@example.com' }; Check = 'Salt'; Expected = 'Warn' }
        @{ What = 'a rename since the password was set'; With = @{ sAMAccountName = 'Svc-Wec' }; Check = 'Salt'; Expected = 'Warn' }
        @{ What = 'another service on the account'; With = @{ servicePrincipalName = @('http/wec.example.com', 'MSSQLSvc/db1') }; Check = 'Other names'; Expected = 'Warn' }
        @{ What = 'a group it does not need'; With = @{ MemberOf = @('CN=Domain Admins') }; Check = 'Rights'; Expected = 'Warn' }
        @{ What = 'a domain any user can join computers to'; With = @{}; Check = 'Computer accounts'; Expected = 'Warn' }
        @{ What = 'a ticket with another encryption type'; With = @{}; Klist = "#0>`tServer: http/wec.example.com @ EXAMPLE.COM`n`tKerbTicket Encryption Type: RSADSI RC4-HMAC(NT)`n`tSession Key Type: AES-256-CTS-HMAC-SHA1-96"; Check = 'Ticket http/wec.example.com'; Expected = 'Fail' }
    ) {
        $ad.Account = Get-Made $With
        if ($Owners) { $ad.Owners = $Owners }
        if ($Records) { Set-Item -Path 'function:Resolve-DnsName' -Value { foreach ($type in $Records) { [pscustomobject]@{ Type = $type } } }.GetNewClosure() }
        if ($Klist) { Set-Item -Path 'function:klist.exe' -Value { $Klist }.GetNewClosure() }
        $result = & $script:Identity -Check -CollectorFqdn 'wec.example.com' -AccountName 'svc-wec'
        ($result | Where-Object { $_.Check -eq $Check }).Result | Should -Be $Expected -Because ($result | Out-String -Width 250)
    }

    It 'deletes the account it made' {
        $ad.Account = Get-Made
        (& $script:Identity -Uninstall -CollectorFqdn 'wec.example.com' -AccountName 'svc-wec' -Confirm:$false).Action | Should -Be 'Removed'
        $ad.Calls | Should -Be 'Remove-ADUser'
    }

    It 'deletes a keytab''s account, with the name ktpass gave it' {
        $ad.Account = Get-Made @{ Description = 'Kerberos identity of the event collector wec.example.com'; servicePrincipalName = @('host/wec.example.com', 'http/wec.example.com') }
        (& $script:Identity -Uninstall -CollectorFqdn 'wec.example.com' -AccountName 'svc-wec' -Confirm:$false).Action | Should -Be 'Removed'
        $ad.Calls | Should -Be 'Remove-ADUser'
    }

    It 'asks before it deletes, and deletes nothing in a preview' {
        $ad.Account = Get-Made
        & $script:Identity -Uninstall -CollectorFqdn 'wec.example.com' -AccountName 'svc-wec' -WhatIf
        $ad.Calls | Should -BeNullOrEmpty

        # A host that can't answer, so the question itself is the error.
        $deleted = New-Object Collections.ArrayList
        $shell = [powershell]::Create()
        try {
            foreach ($pair in @{ Identity = $script:Identity; Kept = Get-Made; Deleted = $deleted }.GetEnumerator()) { $shell.Runspace.SessionStateProxy.SetVariable($pair.Key, $pair.Value) }
            [void]$shell.AddScript({
                    Set-Item -Path 'function:Get-ADDomain' -Value { [pscustomobject]@{ PDCEmulator = 'dc1.example.com'; DNSRoot = 'example.com'; DistinguishedName = 'DC=example,DC=com' } }
                    Set-Item -Path 'function:Get-ADUser' -Value { $Kept }
                    Set-Item -Path 'function:Remove-ADUser' -Value { [void]$Deleted.Add('deleted') }
                    & $Identity -Uninstall -CollectorFqdn 'wec.example.com' -AccountName 'svc-wec'
                })
            [void]$shell.Invoke()
            "$($shell.Streams.Error)" | Should -BeLike '*user interaction*' -Because "it deleted $($deleted.Count) accounts"
        }
        finally { $shell.Dispose() }
        $deleted.Count | Should -Be 0
    }

    It 'keeps an account that has <What>' -ForEach @(
        @{ What = 'another name'; With = @{ servicePrincipalName = @('http/wec.example.com', 'http/other.example.com') }; Said = '*also has http/other.example.com*' }
        @{ What = 'a group'; With = @{ MemberOf = @('CN=Backup') }; Said = '*the group CN=Backup*' }
        @{ What = 'delegation'; With = @{ TrustedForDelegation = $true }; Said = '*also has delegation*' }
        @{ What = 'no mark of ours'; With = @{ Description = 'Kerberos identity of the event collector' }; Said = '*left alone*' }
    ) {
        $ad.Account = Get-Made $With
        { & $script:Identity -Uninstall -CollectorFqdn 'wec.example.com' -AccountName 'svc-wec' -Confirm:$false } | Should -Throw $Said
        $ad.Calls | Should -BeNullOrEmpty
    }
}

Describe 'Test-HyperiWefFlow' {
    BeforeEach {
        # A clock that Start-Sleep moves on, so a wait that runs out takes no time.
        $state = @{ Reads = 0; Seconds = 0 }
        Set-Item -Path 'function:Get-Date' -Value { [datetime]::Now.AddSeconds($state.Seconds) }.GetNewClosure()
        Set-Item -Path 'function:Start-Sleep' -Value { param($Seconds) $state.Seconds += $Seconds }.GetNewClosure()
    }

    It 'warns on event 101 with the words of the event, and restores the pilot' {
        # A pilot that has had this subscription before.
        Set-Item -Path 'function:Get-WinEvent' -Value { [pscustomobject]@{ TimeCreated = (Get-Date).AddMinutes(1); Id = 101; Message = 'The subscription hyperi-wef is created'; Properties = @([pscustomobject]@{ Value = 'hyperi-wef' }) } }
        $results = @(& (Join-Path $script:Wef 'Test-HyperiWefFlow.ps1') -PilotHost localhost -SubscriptionManager 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60' -SkipCollectorCheck -Confirm:$false)
        $connects = $results | Where-Object { $_.Step -eq 'Pilot connects' }
        $connects.Result | Should -Be 'Warn' -Because ($results | Out-String -Width 250)
        $connects.Detail | Should -BeLike '*Event 101: The subscription hyperi-wef is created'
        $written = ($results | Where-Object { $_.Step -eq 'Marker' }).Detail -replace '\A.*?: '
        $written | Should -BeLike 'HyperI WEF flow test *' -Because ($results | Out-String -Width 250)
        ($results | Where-Object { $_.Step -eq 'Collector' }).Detail | Should -BeLike "*Search for '$written' wherever the collector stores events.*"
        ($results | Where-Object { $_.Step -eq 'Restore pilot' }).Result | Should -Be 'Pass'
    }

    It 'goes by the events of the collector it tests, and <What>' -ForEach @(
        @{ What = 'passes where the host reached it'; Reached = 104; Rest = ''; Expected = 'Pass'; Said = 'Event 104*' }
        @{ What = 'fails where the host did not'; Reached = 105; Rest = ''; Expected = 'Fail'; Said = 'Event 105*' }
        @{ What = 'fails where the host has no certificate for it'; Reached = 104; Rest = ",IssuerCA=$('0' * 40)"; Expected = 'Fail'; Said = 'Event 107*' }
    ) {
        # The pilot forwards to another collector too. Newest first.
        Set-Item -Path 'function:Get-WinEvent' -Value {
            foreach ($each in @(107, '5004'), @(101, 'hyperi-wef'), @(105, 'http://old.wec.example.com:5985/wsman'), @(105, 'wec.example.com.au'), @($Reached, 'wec.example.com')) { [pscustomobject]@{ TimeCreated = (Get-Date).AddMinutes(1); Id = $each[0]; Message = "event $($each[0])"; Properties = @([pscustomobject]@{ Value = $each[1] }) } }
        }.GetNewClosure()
        $policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager'
        New-Item -Path $policy -Force | Out-Null
        try {
            New-ItemProperty -LiteralPath $policy -Name 1 -Value 'Server=http://old.wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60' | Out-Null
            $results = @(& (Join-Path $script:Wef 'Test-HyperiWefFlow.ps1') -PilotHost localhost -SubscriptionManager "Server=https://wec.example.com:5986/wsman/SubscriptionManager/WEC,Refresh=60$Rest" -SkipCollectorCheck -Confirm:$false)
        }
        finally { Remove-Item -LiteralPath $policy -Force }
        $connects = $results | Where-Object { $_.Step -eq 'Pilot connects' }
        $connects.Result | Should -Be $Expected -Because ($results | Out-String -Width 250)
        $connects.Detail | Should -BeLike $Said
    }

    It 'on a host with another collector, <What>' -ForEach @(
        @{ What = 'passes on contact with this one'; Id = 104; Name = 'wec.example.com'; Expected = 'Pass'; Said = 'Event 104*' }
        @{ What = 'tells its name from a longer one'; Id = 104; Name = 'wec.example.com'; Other = 'Server=http://wec.example.com.au:5985/wsman/SubscriptionManager/WEC,Refresh=60'; Expected = 'Pass'; Said = 'Event 104*' }
        @{ What = 'warns on a new subscription, which can be either one''s'; Id = 100; Name = 'new'; Expected = 'Warn'; Said = '*event 100 doesn''t say whose*The marker shows*' }
        @{ What = 'warns on a new one it can only partly read'; Id = 101; Name = 'new'; Expected = 'Warn'; Said = '*event 101 doesn''t say whose*' }
        @{ What = 'waits out the refresh, then leaves it to the marker'; Id = 100; Name = 'hyperi-wef'; Expected = 'Warn'; Said = '*within 17 minutes*The marker shows*' }
        @{ What = 'ignores contact from before the test'; Id = 104; Name = 'wec.example.com'; Minutes = -5; Expected = 'Warn'; Said = '*within 17 minutes*' }
        @{ What = 'reads a value in lower case'; Id = 104; Name = 'http://old.wec.example.com:5985/wsman'; Value = 'server=https://wec.example.com:5986/wsman/subscriptionmanager/wec,refresh=900'; Expected = 'Warn'; Said = '*within 17 minutes*' }
        @{ What = 'takes a certificate error as the other''s'; Id = 107; Name = '5004'; Value = "Server=https://wec.example.com:5986/wsman/SubscriptionManager/WEC,Refresh=900, IssuerCA=$('0' * 40)"; Other = "Server=https://old.wec.example.com:5986/wsman/SubscriptionManager/WEC,Refresh=60,IssuerCA=$('1' * 40)"; Expected = 'Warn'; Said = '*within 17 minutes*' }
    ) {
        $asked = if ($Value) { $Value } else { 'Server=https://wec.example.com:5986/wsman/SubscriptionManager/WEC,Refresh=900' }
        $has = if ($Other) { $Other } else { 'Server=http://old.wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60' }
        $after = if ($Minutes) { $Minutes } else { 1 }
        # The first read is before the test changes anything.
        Set-Item -Path 'function:Get-WinEvent' -Value {
            $state.Reads++
            foreach ($each in @(if ($state.Reads -gt 1) { , @($Id, $Name) }) + , @(100, 'hyperi-wef')) { [pscustomobject]@{ TimeCreated = [datetime]::Now.AddMinutes($after); Id = $each[0]; Message = "event $($each[0])"; Properties = @([pscustomobject]@{ Value = $each[1] }) } }
        }.GetNewClosure()
        $policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager'
        New-Item -Path $policy -Force | Out-Null
        try {
            New-ItemProperty -LiteralPath $policy -Name 1 -Value $has | Out-Null
            $results = @(& (Join-Path $script:Wef 'Test-HyperiWefFlow.ps1') -PilotHost localhost -SubscriptionManager $asked -SkipCollectorCheck -Confirm:$false)
        }
        finally { Remove-Item -LiteralPath $policy -Force }
        $connects = $results | Where-Object { $_.Step -eq 'Pilot connects' }
        $connects.Result | Should -Be $Expected -Because ($results | Out-String -Width 250)
        $connects.Detail | Should -BeLike $Said
        ($results | Where-Object { $_.Step -eq 'Wait' }).Detail | Should -Be 'Up to 17 minutes for the pilot to connect, then up to 10 for the marker'
        ($results | Where-Object { $_.Step -eq 'Marker' }).Result | Should -Be 'Pass'
    }

    It 'changes nothing where the policy already has <_>' -ForEach 'http://wec.example.com:5985', 'http://WEC:5985' {
        Set-Item -Path 'function:Get-WinEvent' -Value {}
        Set-Item -Path 'function:Restart-Service' -Value { throw 'WinRM was restarted' }
        $policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager'
        New-Item -Path $policy -Force | Out-Null
        try {
            New-ItemProperty -LiteralPath $policy -Name 1 -Value "Server=$_/wsman/SubscriptionManager/WEC,Refresh=60" | Out-Null
            $results = @(& (Join-Path $script:Wef 'Test-HyperiWefFlow.ps1') -PilotHost localhost -SubscriptionManager 'Server=https://wec.example.com:5986/wsman/SubscriptionManager/WEC,Refresh=60' -SkipCollectorCheck -Confirm:$false)
            (Get-Item -LiteralPath $policy).GetValueNames() | Should -Be '1'
        }
        finally { Remove-Item -LiteralPath $policy -Force }
        $results.Step | Should -Be 'Reach pilot', 'Same collector'
        $results[1].Result | Should -Be 'Warn'
    }

    It 'fails with no other collector and no event, and writes no marker' {
        Set-Item -Path 'function:Get-WinEvent' -Value {}
        $results = @(& (Join-Path $script:Wef 'Test-HyperiWefFlow.ps1') -PilotHost localhost -SubscriptionManager 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60' -SkipCollectorCheck -Confirm:$false)
        ($results | Where-Object { $_.Step -eq 'Pilot connects' }).Result | Should -Be 'Fail' -Because ($results | Out-String -Width 250)
        $results.Step | Should -Not -Contain 'Marker'
        ($results | Where-Object { $_.Step -eq 'Restore pilot' }).Result | Should -Be 'Pass'
    }

    It 'plans the flow test without changing the pilot under -WhatIf' {
        $results = @(& (Join-Path $script:Wef 'Test-HyperiWefFlow.ps1') -PilotHost localhost -SubscriptionManager 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60' -WhatIf)
        ($results | Where-Object { $_.Step -eq 'Reach pilot' }).Result | Should -Be 'Pass'
        ($results | Where-Object { $_.Step -eq 'Plan' }).Detail | Should -Match 'wec.example.com'
        Test-Path -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager' | Should -BeFalse
    }
}
