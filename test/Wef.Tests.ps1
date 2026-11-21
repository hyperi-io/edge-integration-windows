<#
Builds the WEF setup window without showing it, and checks it matches the scripts it runs.
#>

BeforeAll {
    $script:Wef = Join-Path $PSScriptRoot '..\wef'
}

Describe 'Start-HyperiWefSetup' {
    BeforeAll {
        $script:Form = & (Join-Path $script:Wef 'Start-HyperiWefSetup.ps1') -NoShow
    }

    AfterAll { $script:Form.Dispose() }

    It 'has a tab for each script' {
        $pages = $script:Form.Controls | Where-Object { $_ -is [Windows.Forms.TabControl] } | ForEach-Object { $_.TabPages.Count }
        $pages | Should -Be @($script:Form.Tag).Count
    }

    It 'offers only parameters <Script> takes' -ForEach @(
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

    It 'passes the audit policy file' {
        $result = & $script:Checker -Stage Preflight
        ($result | Where-Object { $_.Check -eq 'Audit policy file' }).Result | Should -Be 'Pass'
    }

    It 'reports every host check on a host with no WEF GPO' {
        $result = @(& $script:Checker -Stage Host)
        $result.Check | Should -Contain 'Forwarding'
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
    BeforeAll { $script:Installer = Join-Path $script:Wef 'Install-HyperiWecServer.ps1' }

    It 'writes a source-initiated subscription carrying the <Selection> selection' -ForEach @(
        @{ Selection = 'Full'; File = 'hyperi-wef-subscription.xml'; Name = 'hyperi-wef' }
        @{ Selection = 'Basic'; File = 'hyperi-wef-subscription-basic.xml'; Name = 'hyperi-wef-basic' }
    ) {
        $path = Join-Path $TestDrive "$Name.xml"
        & $script:Installer -Selection $Selection -SubscriptionPath $path | Out-Null
        [xml]$subscription = Get-Content -LiteralPath $path -Raw
        $root = $subscription.Subscription
        $root.SubscriptionId | Should -Be $Name
        $root.SubscriptionType | Should -Be 'SourceInitiated'
        $root.ReadExistingEvents | Should -Be 'false'
        $root.AllowedSourceDomainComputers | Should -Be 'O:NSG:NSD:(A;;GA;;;DC)(A;;GA;;;DD)'
        [xml]$query = $root.Query.'#cdata-section'
        [xml]$source = Get-Content -LiteralPath (Join-Path $script:Wef $File) -Raw
        $query.QueryList.OuterXml | Should -Be $source.QueryList.OuterXml
    }
}
