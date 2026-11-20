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

Describe 'Run key auditing in the audit policy GPO' {
    BeforeAll {
        $script:Sddl = [regex]::Match((Get-Content -LiteralPath (Join-Path $script:Wef 'New-HyperiWefGpo.ps1') -Raw), "\`$RunKeySddl = '([^']+)'").Groups[1].Value

        function Get-AceSet {
            # Allow ACEs with the inherited flag dropped and access in the hex form Windows reports, sorted.
            param([string]$Sddl)
            $descriptor = New-Object Security.AccessControl.RawSecurityDescriptor($Sddl)
            $aces = foreach ($ace in $descriptor.DiscretionaryAcl) {
                $flags = ([int]$ace.AceFlags) -band (-bnot [int][Security.AccessControl.AceFlags]::Inherited)
                "$($ace.SecurityIdentifier)|$($ace.AccessMask)|$flags"
            }
            return @($aces | Sort-Object -Unique)
        }
    }

    It 'keeps the default permissions of <_>' -ForEach 'Run', 'RunOnce' {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("SOFTWARE\Microsoft\Windows\CurrentVersion\$_")
        try { $live = $key.GetAccessControl().GetSecurityDescriptorSddlForm('Access') } finally { $key.Dispose() }
        $wanted = ($script:Sddl -split 'S:')[0]
        Get-AceSet -Sddl $wanted | Should -Be (Get-AceSet -Sddl $live) -Because "live $_ DACL is $live"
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
