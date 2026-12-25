<#
.SYNOPSIS
Runs the TLS check's judge over every shared test case.

.DESCRIPTION
Loads the functions and settings of tls/Invoke-HyperiTlsCheck.ps1 without running the check, so the
script needs no test switch of its own. It changes nothing on the host.
#>
#Requires -Version 5.1
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '', Justification = 'Pester reads Cases at discovery.')]
param()

BeforeDiscovery {
    $Cases = @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot '..\compliance\cases') -Filter *.json | ForEach-Object { @{ Name = $_.BaseName; Path = $_.FullName } })
}

BeforeAll {
    $script:CheckPath = Join-Path $PSScriptRoot '..\tls\Invoke-HyperiTlsCheck.ps1'
    $tokens = $null
    $problems = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($script:CheckPath, [ref]$tokens, [ref]$problems)
    if ($problems) { throw "$($problems[0])" }
    $wanted = $ast.EndBlock.Statements | Where-Object {
        $_ -is [Management.Automation.Language.FunctionDefinitionAst] -or
        ($_ -is [Management.Automation.Language.AssignmentStatementAst] -and $_.Left.Extent.Text -cmatch '^\$[A-Z]')
    }
    . ([scriptblock]::Create((@('Set-StrictMode -Version 3.0') + @($wanted | ForEach-Object { $_.Extent.Text })) -join "`n"))

    $script:SharedDocument = ConvertFrom-JsonText -Text ([IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\compliance\compliance.json')))
}

Describe 'the shared test cases' {
    It 'finds them' -TestCases @{ Count = @($Cases).Count } { $Count | Should -BeGreaterThan 50 }

    It '<Name>' -TestCases $Cases {
        $case = ConvertFrom-JsonText -Text ([IO.File]::ReadAllText($Path)) -MaxDepth 32
        $given = Invoke-Judge -Scan $case -Shared $script:SharedDocument
        for ($i = 0; $i -lt [Math]::Max($given.Records.Count, $case['records'].Count); $i++) {
            $want = if ($i -lt $case['records'].Count) { ConvertTo-JsonText -Value $case['records'][$i] -Sorted } else { 'no record' }
            $got = if ($i -lt $given.Records.Count) { ConvertTo-JsonText -Value $given.Records[$i] -Sorted } else { 'no record' }
            $got | Should -BeExactly $want -Because "record $($i + 1) of $($case['records'].Count)"
        }
        ConvertTo-JsonText -Value $given.State -Sorted | Should -BeExactly (ConvertTo-JsonText -Value $case['state_after'] -Sorted) -Because 'the state it leaves'
    }

    It 'keeps every record of <Name> under 7,000 bytes' -TestCases $Cases {
        $case = ConvertFrom-JsonText -Text ([IO.File]::ReadAllText($Path)) -MaxDepth 32
        foreach ($record in (Invoke-Judge -Scan $case -Shared $script:SharedDocument).Records) {
            (ConvertTo-JsonText -Value $record).Length | Should -BeLessOrEqual 7000
        }
    }
}
