<#
Runs the WEF scripts that need no domain against a Windows runner. They change
the collector's configuration, so run this on a host you can spare.
#>

BeforeAll {
    $script:Wef = Join-Path $PSScriptRoot '..\wef'
    $script:Name = 'hyperi-wef-test'
    $script:Folder = Join-Path $env:SystemDrive ('hp' + [guid]::NewGuid().ToString('N').Substring(0, 12))
    $script:Collector = Join-Path $script:Wef 'New-HyperiWecSubscription.ps1'

    function Get-ForwardedEventsSetting {
        param([string]$Name)
        $line = (& wevtutil.exe gl ForwardedEvents) -match "^\s*${Name}:"
        return ($line -replace "^\s*${Name}:\s*", '').Trim()
    }
}

Describe 'New-HyperiWecSubscription' {
    BeforeAll {
        $script:Default = Get-ForwardedEventsSetting -Name logFileName
        # The runner has no domain, so Authenticated Users stands in for Domain Computers.
        $script:Sources = 'O:NSG:BAD:P(A;;GA;;;S-1-5-11)'
        $script:Result = & $script:Collector -Name $script:Name -LogFolder $script:Folder -LogSizeGB 2 -AllowedSources $script:Sources
        $script:Subscription = [xml]((& wecutil.exe gs $script:Name /f:xml) -join "`n")
    }

    AfterAll {
        & wecutil.exe ds $script:Name 2>&1 | Out-Null
        & wevtutil.exe sl ForwardedEvents "/lfn:$($script:Default)" 2>&1 | Out-Null
        Remove-Item -LiteralPath $script:Folder -Recurse -Force -ErrorAction SilentlyContinue
    }

    It 'creates a source-initiated subscription that forwards events as XML' {
        $script:Subscription.Subscription.SubscriptionType | Should -Be 'SourceInitiated'
        $script:Subscription.Subscription.ContentFormat | Should -Be 'Events'
    }

    It 'carries every query of the selection' {
        $query = [xml]$script:Subscription.SelectSingleNode('//*[local-name()="Query"]').InnerText
        @($query.QueryList.Query).Count | Should -Be $script:Result.Queries
        $script:Result.Queries | Should -BeGreaterThan 0
    }

    It 'moves ForwardedEvents and sets its size' {
        Get-ForwardedEventsSetting -Name logFileName | Should -BeLike "$($script:Folder)*"
        Get-ForwardedEventsSetting -Name maxSize | Should -Be ([string](2 * 1GB))
    }

    It 'replaces the subscription when run again' {
        & $script:Collector -Name $script:Name -LogFolder $script:Folder -LogSizeGB 2 -AllowedSources $script:Sources | Out-Null
        @(& wecutil.exe es | Where-Object { $_ -eq $script:Name }).Count | Should -Be 1
    }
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
        @{ Script = 'New-HyperiWecSubscription.ps1' }
    ) {
        $tab = @($script:Form.Tag) | Where-Object { $_.Script -eq $Script }
        $tab | Should -Not -BeNullOrEmpty
        $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $script:Wef $Script), [ref]$null, [ref]$null)
        $parameters = $ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath }
        foreach ($field in $tab.Fields) { $parameters | Should -Contain $field.Name }
    }
}
