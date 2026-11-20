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
    ) {
        $tab = @($script:Form.Tag) | Where-Object { $_.Script -eq $Script }
        $tab | Should -Not -BeNullOrEmpty
        $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $script:Wef $Script), [ref]$null, [ref]$null)
        $parameters = $ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath }
        foreach ($field in $tab.Fields) { $parameters | Should -Contain $field.Name }
    }
}
