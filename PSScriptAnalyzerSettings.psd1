@{
    Severity = @('Error', 'Warning')
    Rules    = @{
        # Scripts run on hosts that have Windows PowerShell 5.1 and nothing newer.
        PSUseCompatibleSyntax = @{
            Enable         = $true
            TargetVersions = @('5.1')
        }
    }
}
