<#
.SYNOPSIS
Runs the TLS check's judge over every shared test case, then its reader over this host.

.DESCRIPTION
Loads the functions and settings of tls/Invoke-HyperiTlsCheck.ps1 without running the check, so the
script needs no test switch of its own. Run elevated on a disposable host: it makes a registry key.
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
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
            $got.Length | Should -BeLessOrEqual 7000
        }
        ConvertTo-JsonText -Value $given.State -Sorted | Should -BeExactly (ConvertTo-JsonText -Value $case['state_after'] -Sorted) -Because 'the state it leaves'
    }
}

Describe 'who can write a key' {
    It 'finds "<Found>" in <Sddl>' -TestCases @(
        @{ Sddl = 'O:SYG:SYD:(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;BU)'; Found = '' }
        @{ Sddl = 'O:BAG:SYD:(A;;KA;;;BA)(A;CIIO;KA;;;BU)'; Found = '' }
        @{ Sddl = 'O:BAG:SYD:(A;;KA;;;BA)(D;;KA;;;BU)'; Found = '' }
        @{ Sddl = 'O:BUG:SYD:(A;;KA;;;BA)'; Found = 'S-1-5-32-545' }
        @{ Sddl = 'O:BAG:SYD:(A;;KA;;;BA)(A;;KA;;;BU)'; Found = 'S-1-5-32-545' }
        @{ Sddl = 'O:BAG:SYD:(D;;KA;;;BU)(A;;DC;;;AU)'; Found = 'S-1-5-11' }
        @{ Sddl = 'O:BAG:SYD:(A;;LC;;;AU)'; Found = 'S-1-5-11' }
        @{ Sddl = 'O:BAG:SYD:(A;;SD;;;AU)'; Found = 'S-1-5-11' }
        @{ Sddl = 'O:BAG:SYD:(A;;WD;;;AU)'; Found = 'S-1-5-11' }
        @{ Sddl = 'O:BAG:SYD:(A;;WO;;;AU)'; Found = 'S-1-5-11' }
        @{ Sddl = 'O:BAG:SYD:(A;;GA;;;LS)'; Found = 'S-1-5-19' }
        @{ Sddl = 'O:BAG:SYD:(A;;GW;;;WD)'; Found = 'S-1-1-0' }
        @{ Sddl = 'O:BAG:SYD:(XA;;KA;;;BU;(Member_of {SID(BA)}))'; Found = 'S-1-5-32-545' }
        @{ Sddl = 'O:BAG:SYD:(A;;KA;;;CY)'; Found = 'S-1-5-32-569' }
        @{ Sddl = 'O:BAG:SYD:NO_ACCESS_CONTROL'; Found = 'S-1-1-0' }
        @{ Sddl = 'G:SYD:(A;;KA;;;BA)'; Found = 'no owner' }
    ) {
        @(Get-UntrustedSid -Sddl $Sddl -Mask $KeyWriteMask -Trusted $AdminSids) -join ',' | Should -BeExactly $Found
    }
}

Describe 'the versions a build uses' {
    BeforeAll {
        function Get-TestFact {
            param([int]$Build, [hashtable]$Enabled = @{}, [string]$Problem = '')
            $read = @{}
            foreach ($name in 'SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1', 'TLS 1.2', 'TLS 1.3') {
                $read[$name] = [pscustomobject]@{ Set = $Enabled.ContainsKey($name); Value = $Enabled[$name]; Problem = $Problem }
            }
            return , @(Get-VersionFact -Target @{ id = 'os-schannel' } -Build $Build -Enabled $read)
        }
    }

    It 'gives build <Build> with <Why> as <Want>' -TestCases @(
        @{ Why = 'nothing set'; Build = 9600; Enabled = @{}; Want = 'default: SSL 3.0, TLS 1.0, TLS 1.1, TLS 1.2' }
        @{ Why = 'nothing set'; Build = 17763; Enabled = @{}; Want = 'default: TLS 1.0, TLS 1.1, TLS 1.2' }
        @{ Why = 'TLS 1.3 set, which it lacks'; Build = 19045; Enabled = @{ 'TLS 1.3' = 1 }; Want = 'default: TLS 1.0, TLS 1.1, TLS 1.2' }
        @{ Why = 'nothing set'; Build = 20348; Enabled = @{}; Want = 'default: TLS 1.0, TLS 1.1, TLS 1.2, TLS 1.3' }
        @{ Why = 'all but TLS 1.3 off'; Build = 26100; Enabled = @{ 'TLS 1.0' = 0; 'TLS 1.1' = 0; 'TLS 1.2' = 0 }; Want = 'registry: TLS 1.3' }
        @{ Why = 'SSL 3.0 on'; Build = 26100; Enabled = @{ 'SSL 3.0' = -1; 'TLS 1.0' = 0; 'TLS 1.1' = 0 }; Want = 'registry: SSL 3.0, TLS 1.2, TLS 1.3' }
        @{ Why = 'nothing set'; Build = 26200; Enabled = @{}; Want = 'default: not_set | default: TLS 1.2, TLS 1.3' }
        @{ Why = 'the older ones off'; Build = 26200; Enabled = @{ 'TLS 1.0' = 0; 'TLS 1.1' = 0 }; Want = 'registry: TLS 1.2, TLS 1.3' }
        @{ Why = 'all off'; Build = 20348; Enabled = @{ 'TLS 1.0' = 0; 'TLS 1.1' = 0; 'TLS 1.2' = 0; 'TLS 1.3' = 0 }; Want = 'registry: off' }
        @{ Why = 'text for a number'; Build = 20348; Enabled = @{ 'TLS 1.0' = '0' }; Want = 'default: error' }
        @{ Why = 'nothing set'; Build = 7601; Enabled = @{}; Want = 'default: not_set' }
    ) {
        $said = foreach ($fact in (Get-TestFact -Build $Build -Enabled $Enabled)) {
            $what = if ($fact.Contains('values')) { $fact['values'] -join ', ' } elseif ($fact.Contains('off')) { 'off' } else { $fact['unreadable'] }
            "$($fact['method']): $what"
        }
        $said -join ' | ' | Should -BeExactly $Want
    }

    It 'says so when others can write a key' {
        (Get-TestFact -Build 20348 -Problem 'untrusted')[0]['unreadable'] | Should -BeExactly 'untrusted'
    }
}

Describe 'this host' {
    BeforeAll {
        $script:Facts = @(Get-SchannelFact -Names $script:SharedDocument['checks']['targets'] -Windows (Get-WindowsVersion))
        function Get-HostFact {
            param([string]$Check)
            return $script:Facts | Where-Object { $_['check'] -ceq $Check }
        }
    }

    It 'has the suites and groups Windows lists' {
        (Get-HostFact -Check 'tls.ciphers')['values'] -join ',' | Should -BeExactly ((Get-TlsCipherSuite).Name -join ',')
        (Get-HostFact -Check 'tls.groups')['values'] -join ',' | Should -BeExactly ((Get-TlsEccCurve) -join ',')
    }

    It 'has signatures, and versions for each side' {
        (Get-HostFact -Check 'tls.signatures')['values'] | Should -Contain 'ECDSA/SHA384'
        Get-HostFact -Check 'tls.versions' | ForEach-Object { $_['target']['role'] } | Should -Be 'server', 'client'
    }

    It 'could be set to every suite it has' {
        $fact = Get-HostFact -Check 'tls.ciphers'
        $fact['values'] | Where-Object { $fact['available'] -cnotcontains $_ } | Should -BeNullOrEmpty
    }

    It 'has a full version, and a name with the release in it' {
        $windows = Get-WindowsVersion
        Write-Host (Get-Acl 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').Sddl
        $update = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR
        $windows.Version | Should -BeExactly "10.0.$([Environment]::OSVersion.Version.Build).$update"
        $windows.Name | Should -Match '\AWindows (Server \d{4}|1[01] \w+)\z'
    }

    It 'gives no value from a key others can write, or from one below it' {
        (Read-MachineValue -Path 'SOFTWARE\HyperI-Not-There\Deeper' -Name 'x').Problem | Should -BeExactly ''
        $path = 'HKLM:\SOFTWARE\HyperI-Test-Loose'
        New-Item -Path $path -Value 'x' | Out-Null
        try {
            (Read-MachineValue -Path 'SOFTWARE\HyperI-Test-Loose' -Name '').Value | Should -BeExactly 'x'
            $acl = Get-Acl $path
            $users = [Security.Principal.SecurityIdentifier]'S-1-5-32-545'
            $acl.AddAccessRule((New-Object Security.AccessControl.RegistryAccessRule($users, 'SetValue', 'Allow')))
            Set-Acl $path $acl
            $read = Read-MachineValue -Path 'SOFTWARE\HyperI-Test-Loose' -Name ''
            $read.Problem | Should -BeExactly 'untrusted'
            $read.Value | Should -BeNullOrEmpty
            (Read-MachineValue -Path 'SOFTWARE\HyperI-Test-Loose\Missing' -Name 'x').Problem | Should -BeExactly 'untrusted'
        }
        finally { Remove-Item $path }
    }
}
