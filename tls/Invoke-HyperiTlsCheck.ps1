<#
.SYNOPSIS
Report how this host's Windows TLS settings compare with a profile, as events.

.DESCRIPTION
Reads what Schannel uses for an application that sets nothing of its own: TLS versions, cipher suites,
key exchange groups and signature algorithms. It compares them with a profile and writes one JSON record
an event to the HyperI-Compliance log, for Windows Event Forwarding to collect. Every result goes at
start, once a day and when it changes. In between, a run writes its summary alone.

It changes no setting, opens no connection and starts no program. Install-HyperiTlsCheck.ps1 books it
hourly. A run checks nothing, says so and exits with 1 when an account that is not an administrator can
change the script, its task, a file beside it or a folder above it. It does nothing where hyperi-agent
runs, which reports the host itself.

A profile.json beside the script takes the place of -TlsCheckProfile.

.PARAMETER TlsCheckProfile
A built-in profile, cnsa2 or cnsa2-strict.

.PARAMETER IntervalSeconds
How often it is booked to run, which each summary says.

.PARAMETER Show
Print the records and write nothing.

.EXAMPLE
& 'C:\Program Files\HyperI\TlsCheck\Invoke-HyperiTlsCheck.ps1' -Show
#>
#Requires -Version 5.1
#Requires -PSEdition Desktop
[CmdletBinding()]
param(
    [ValidatePattern('^[a-z0-9][a-z0-9-]{0,62}$')]
    [string]$TlsCheckProfile = 'cnsa2',

    [ValidateRange(300, 86400)]
    [int]$IntervalSeconds = 3600,

    [switch]$Show
)

# Cmdlets load from Windows' own modules, whatever the account's environment says.
if (-not $Show) { $env:PSModulePath = "$PSHOME\Modules" }

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$Axes = @('versions', 'ciphers', 'groups', 'signatures', 'certificates')
$StatusIds = @{ pass = 1; warn = 2; fail = 3; unknown = 0; other = 99 }
$StatusNames = @{ pass = 'Pass'; warn = 'Warning'; fail = 'Fail'; unknown = 'Unknown'; other = 'Other' }
# The summary takes the last of these any check has.
$Worse = @('other', 'pass', 'warn', 'unknown', 'fail')
$Counted = [ordered]@{ pass = 'passed'; warn = 'warned'; fail = 'failed'; unknown = 'unreadable'; other = 'not_in_use' }
$Severities = @{ low = 2; medium = 3; high = 4; critical = 5 }
$UnreadableReasons = @{
    permission_denied = 'the reader has no permission'
    not_found         = 'its settings were not found'
    timeout           = 'reading it took too long'
    too_large         = 'its settings are over the size limit'
    not_set           = "it is not set, and this version's default is not known"
    untrusted         = 'an account that is not an administrator can change its settings'
    error             = 'its settings could not be read'
}
$MaxName = 64
$MaxDetail = 500
$MaxText = 800
# A list inside a detail, which leaves room for the words around it.
$MaxPart = 150
$MaxValues = 512
# Seconds the clock can move between two runs before that reads as a restart. The first run is a minute after a start, so two starts are further apart.
$BootSlack = 30
# Characters in a list from the registry, which are 256 KiB there. It is checked before it is split.
$MaxListText = 128KB
$MaxFileBytes = 4MB
$NamePattern = '^[A-Za-z0-9][A-Za-z0-9 ._+/-]{0,63}$'
# The versions a live test asks for one by one, so one it lacks was refused.
$AskedVersions = @('TLSv1.0', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3')

# The registry keys a scan reads.
$SchannelKey = 'SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL'
$PolicyKey = 'SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL'
$LocalKey = 'SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local'
$DefaultKey = "$LocalKey\SSL"
$ProviderKey = 'SYSTEM\CurrentControlSet\Control\Cryptography\Providers\Microsoft SSL Protocol Provider\UM\00010002'
$WindowsKey = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$SuiteTable = '00010002'
$SignatureTable = '00010003'
# SYSTEM, Administrators, TrustedInstaller, then an object's creator and owner, who is checked as its owner.
$AdminSids = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464', 'S-1-3-0', 'S-1-3-4')
# Who else a stock Windows lets write a key: Cryptographic Operators for the key that holds the default lists and all below it, and the Software Protection service.
$StockWriters = @{
    $LocalKey = 'S-1-5-32-569'
    $WindowsKey = 'S-1-5-80-123231216-2592883651-3715271367-3753151631-4175906628'
}
# Set a value, make a key or a link, delete, change the access list or the owner.
$KeyWriteMask = 0x500D0026
# In a key further up, only what could put another key or a link below it.
$KeyAboveMask = 0x500C0024
# Every group Schannel takes before build 26100, from Microsoft's list of supported groups.
$ClassicGroups = @('curve25519', 'nistP256', 'nistP384', 'brainpoolP256r1', 'brainpoolP384r1', 'brainpoolP512r1', 'nistP192', 'nistP224', 'nistP521', 'secP160k1', 'secP160r1', 'secP160r2', 'secP192k1', 'secP224k1', 'secP256k1')

# What a run is and where it keeps things. git archive fills in the version.
$ProductName = 'edge-integration-windows'
$ProductUrl = 'https://hyperi.io/open-source/edge-integration-windows/'
$ProductVersion = '$Format:%(describe:tags=true)$' -replace '\A(\$Format.*)?\z', '0.0.0-dev' -replace '\Av', ''
$SetTitle = 'TLS check'
$LogName = 'HyperI-Compliance'
$StateKey = 'SOFTWARE\HyperI\TlsCheck'
$JobAccount = 'NT SERVICE\HyperITlsCheck'
$TaskFile = "$([Environment]::SystemDirectory)\Tasks\HyperI\TlsCheck"
$AgentKey = 'SYSTEM\CurrentControlSet\Services\HyperIAgent'
$ServiceDisabled = 4
$ListsHash = 'dad88ef6feca9b6df936de54c80f1a7c74495c066257e73c0aa11a6104cf25ff'
$TimeFormat = "yyyy-MM-dd'T'HH:mm:ss'Z'"
$TimePattern = '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'
$AclSections = [Security.AccessControl.AccessControlSections]'Owner, Access'
# Why something the check runs on can't be trusted.
$TrustWords = @{
    writable = 'can be changed by an account that is not an administrator'
    link     = 'is a link'
    unread   = 'could not be looked at'
    mismatch = 'is not the one this version came with'
}
# Write, add to, delete, or change the attributes, access list or owner.
$FileWriteMask = 0x500D0156
# In a folder further up, only what could replace the folder below it: any user may add a folder to a disk's root.
$FolderAboveMask = 0x100D0040

function Get-Field {
    # A key's value, or the default where it is absent. PowerShell's own $table.Name finds a key named Keys or Count first.
    param([Collections.IDictionary]$Table, [string]$Name, $Default = $null)
    if ($null -ne $Table -and $Table.Contains($Name)) { return , $Table[$Name] }
    return , $Default
}

function Get-KeyName {
    param([Collections.IDictionary]$Table)
    $names = @(foreach ($key in $Table.get_Keys()) { [string]$key })
    return , $names
}

function ConvertTo-List {
    param($Value)
    if ($null -eq $Value) { return , @() }
    if ($Value -is [Collections.IDictionary] -or $Value -isnot [Collections.IList]) { return , @($Value) }
    return , [object[]]$Value
}

function ConvertTo-OrdinalTable {
    # JavaScriptSerializer's result, with keys that keep their case and order. It turns "\/Date(0)\/" into a date, which no file here holds.
    param($Value)
    if ($Value -is [Collections.IDictionary]) {
        $table = New-Object Collections.Specialized.OrderedDictionary ([StringComparer]::Ordinal)
        foreach ($entry in $Value.GetEnumerator()) { $table[[string]$entry.Key] = ConvertTo-OrdinalTable -Value $entry.Value }
        return $table
    }
    if ($Value -is [Collections.IList]) {
        $items = New-Object object[] $Value.Count
        for ($i = 0; $i -lt $items.Length; $i++) { $items[$i] = ConvertTo-OrdinalTable -Value $Value[$i] }
        return , $items
    }
    if ($Value -is [datetime]) { throw 'a date in the serializer''s own form' }
    return $Value
}

function ConvertFrom-JsonText {
    # ConvertFrom-Json folds the case of keys, so two that differ by case alone stop it.
    param([string]$Text, [int]$MaxDepth = 16)
    Add-Type -AssemblyName System.Web.Extensions
    $serializer = New-Object Web.Script.Serialization.JavaScriptSerializer
    $serializer.MaxJsonLength = $MaxFileBytes
    $serializer.RecursionLimit = $MaxDepth
    return ConvertTo-OrdinalTable -Value $serializer.DeserializeObject($Text)
}

function ConvertTo-JsonText {
    # Compact JSON. ConvertTo-Json writes < > & and ' as six characters each, which can take a record over its limit.
    param($Value, [switch]$Sorted)
    if ($null -eq $Value) { return 'null' }
    if ($Value -is [bool]) { return $(if ($Value) { 'true' } else { 'false' }) }
    if ($Value -is [string]) {
        $out = New-Object Text.StringBuilder
        [void]$out.Append('"')
        foreach ($char in $Value.ToCharArray()) {
            if ($char -eq '"' -or $char -eq '\') { [void]$out.Append('\').Append($char) }
            elseif ([int]$char -lt 32 -or [int]$char -gt 126) { [void]$out.Append('\u').Append(([int]$char).ToString('x4')) }
            else { [void]$out.Append($char) }
        }
        return $out.Append('"').ToString()
    }
    if ($Value -is [Collections.IDictionary]) {
        [string[]]$keys = Get-KeyName -Table $Value
        if ($Sorted) { [Array]::Sort($keys, [StringComparer]::Ordinal) }
        $pairs = foreach ($key in $keys) { (ConvertTo-JsonText -Value $key) + ':' + (ConvertTo-JsonText -Value $Value[$key] -Sorted:$Sorted) }
        return '{' + (@($pairs) -join ',') + '}'
    }
    if ($Value -is [Collections.IList]) {
        $items = foreach ($item in $Value) { ConvertTo-JsonText -Value $item -Sorted:$Sorted }
        return '[' + (@($items) -join ',') + ']'
    }
    return [Convert]::ToString($Value, [Globalization.CultureInfo]::InvariantCulture)
}

function Get-Sha256 {
    param([string]$Text)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))) -replace '-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Get-JsonWidth {
    # The length of text in JSON, where a quote or a backslash takes two.
    param([string]$Text)
    return 3 * $Text.Length - $Text.Replace('"', '').Length - $Text.Replace('\', '').Length
}

function ConvertTo-CleanText {
    # Printable ASCII, cut to a number of characters of JSON. A surrogate pair is one character.
    param($Value, [int]$Limit = 256)
    $text = if ($null -eq $Value) { '' } else { [string]$Value }
    $text = [regex]::Replace($text, '[\uD800-\uDBFF][\uDC00-\uDFFF]', [string][char]0x80)
    if ($text.Length -gt $Limit) { $text = $text.Substring(0, $Limit) }
    $text = [regex]::Replace($text, '[^\x20-\x7e]', '?')
    while ((Get-JsonWidth -Text $text) -gt $Limit) { $text = $text.Substring(0, $text.Length - 1) }
    return $text
}

function Format-Label {
    # A profile's name or version as a record has it, and nothing for any other type.
    param($Value, [int]$Limit)
    if ($Value -is [string]) { return ConvertTo-CleanText -Value $Value -Limit $Limit }
    if ($Value -is [bool] -or $Value -isnot [ValueType]) { return '' }
    return ConvertTo-CleanText -Value (ConvertTo-JsonText -Value $Value) -Limit $Limit
}

function Join-Name {
    # One list, saying how many did not fit in the limit.
    param([object[]]$Items, [int]$Limit = $MaxText)
    $all = @($Items)
    $text = $all -join ', '
    $kept = $all.Count
    while ((Get-JsonWidth -Text $text) -gt $Limit) {
        $kept--
        $head = if ($kept -gt 0) { $all[0..($kept - 1)] -join ', ' } else { '' }
        $text = "$head and $($all.Count - $kept) more"
    }
    return $text
}

function Select-Unique {
    # Each text once, in order, with case kept apart.
    param([object[]]$Items)
    $seen = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $kept = @(foreach ($item in $Items) { if ($seen.Add([string]$item)) { [string]$item } })
    return , $kept
}

function ConvertTo-ShownName {
    # Names as a record shows them, each once. A cut one ends in a question mark, which no name can.
    param([object[]]$Names)
    $shown = @(foreach ($name in $Names) {
            $whole = [regex]::Replace($name, '[\uD800-\uDBFF][\uDC00-\uDFFF]', '?')
            $kept = ConvertTo-CleanText -Value $whole -Limit $MaxName
            if ($kept.Length -eq $whole.Length) { $kept } else { "$(ConvertTo-CleanText -Value $whole -Limit ($MaxName - 1))?" }
        })
    return , (Select-Unique -Items $shown)
}

function Deny-Document {
    # Stops on a profile or a check file that can't be used, with its status code.
    param([string]$Code, [string]$Message)
    $problem = New-Object InvalidOperationException($Message)
    $problem.Data['code'] = $Code
    throw $problem
}

function ConvertTo-Day {
    param([string]$Text)
    $day = [datetime]::MinValue
    $read = [datetime]::TryParseExact($Text, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$day)
    if ($read) { return $day }
    return $null
}

function Format-Day {
    param([datetime]$Day)
    return $Day.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
}

function Format-Time {
    param([datetime]$Time)
    return $Time.ToString($TimeFormat, [Globalization.CultureInfo]::InvariantCulture)
}

function ConvertTo-UtcTime {
    param([string]$Text)
    return [DateTimeOffset]::Parse($Text, [Globalization.CultureInfo]::InvariantCulture).UtcDateTime
}

# Schemas

function Test-Text {
    # A schema's $ is the end of the text. In .NET it also comes before a last newline.
    param($Value, [string]$Pattern)
    return $Value -is [string] -and [regex]::IsMatch($Value, $Pattern.Replace('$', '\z'))
}

function Test-WholeNumber {
    param($Value)
    # JSON's 1.0 is a whole number too.
    if ($Value -is [decimal] -or $Value -is [double]) { return [Math]::Truncate($Value) -eq $Value }
    return $Value -is [int] -or $Value -is [long]
}

function Test-Listed {
    # By code point, as -ccontains passes over a soft hyphen or a NUL.
    param([string[]]$List, [string]$Text)
    return $null -ne $List -and [Array]::IndexOf($List, $Text) -ge 0
}

function Test-KeySet {
    # An object with every required key and none but the allowed ones.
    param($Value, [string[]]$Required, [string[]]$Allowed)
    if ($Value -isnot [Collections.IDictionary]) { return $false }
    foreach ($key in $Required) { if (-not $Value.Contains($key)) { return $false } }
    foreach ($key in (Get-KeyName -Table $Value)) { if (-not (Test-Listed -List $Allowed -Text $key)) { return $false } }
    return $true
}

function Test-DayText {
    param($Value)
    return (Test-Text -Value $Value -Pattern '^20[0-9]{2}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])$') -and $null -ne (ConvertTo-Day -Text $Value)
}

function Test-NameList {
    param($Value)
    if ($Value -isnot [object[]]) { return Test-Text -Value $Value -Pattern $NamePattern }
    if ($Value.Length -gt 128) { return $false }
    foreach ($item in $Value) { if (-not (Test-Text -Value $item -Pattern $NamePattern)) { return $false } }
    return $true
}

function Test-DatedName {
    param($Value, [string]$DateKey)
    if (-not (Test-KeySet -Value $Value -Required 'name', $DateKey -Allowed 'name', $DateKey)) { return $false }
    return (Test-Text -Value $Value['name'] -Pattern $NamePattern) -and (Test-DayText -Value $Value[$DateKey])
}

function Test-AxisDocument {
    param($Value)
    if ($Value -isnot [Collections.IDictionary]) { return Test-NameList -Value $Value }
    if (-not (Test-KeySet -Value $Value -Required @() -Allowed 'allow', 'until', 'require', 'replace')) { return $false }
    if ($Value.Contains('allow') -and -not (Test-NameList -Value $Value['allow'])) { return $false }
    if ($Value.Contains('replace') -and $Value['replace'] -isnot [bool]) { return $false }
    if ($Value.Contains('until')) {
        $until = $Value['until']
        if ($until -isnot [object[]] -or $until.Length -gt 128) { return $false }
        foreach ($entry in $until) { if (-not (Test-DatedName -Value $entry -DateKey 'date')) { return $false } }
    }
    if ($Value.Contains('require')) {
        $require = $Value['require']
        if ($require -is [object[]]) {
            if ($require.Length -gt 16) { return $false }
            foreach ($entry in $require) {
                if (-not ((Test-Text -Value $entry -Pattern $NamePattern) -or (Test-DatedName -Value $entry -DateKey 'from'))) { return $false }
            }
        }
        elseif (-not (Test-Text -Value $require -Pattern $NamePattern)) { return $false }
    }
    return $true
}

function Test-OwnName {
    # Whether each spelling is of one name, and none is a list of cipher suites or the size of an RSA key.
    param([string]$Axis, [Collections.IDictionary]$Rows)
    $taken = New-Object 'Collections.Generic.HashSet[string]' ([string[]]('high', 'medium', 'default'), [StringComparer]::Ordinal)
    foreach ($name in (Get-KeyName -Table $Rows)) {
        $words = @($name) + (ConvertTo-List -Value (Get-Field -Table $Rows[$name] -Name 'also'))
        foreach ($word in $words) {
            if (Get-RsaSize -Name $word) { return $false }
            # OpenSSL reads a word such as AES128, ECDHE+AESGCM or TLSv1.2 as a class of suites.
            if ($Axis -ceq 'ciphers' -and ($word -cnotmatch '[-_]' -or $word -cmatch '\+' -or $word -match '\Atlsv')) { return $false }
        }
        $spellings = @(foreach ($word in $words + (ConvertTo-List -Value (Get-Field -Table $Rows[$name] -Name 'code'))) { ConvertTo-NameKey -Name $word })
        foreach ($spelling in (Select-Unique -Items $spellings)) { if (-not $taken.Add($spelling)) { return $false } }
    }
    return $true
}

function Test-NameTable {
    # A profile's own names, by axis.
    param($Value)
    if (-not (Test-KeySet -Value $Value -Required @() -Allowed $Axes)) { return $false }
    foreach ($axis in (Get-KeyName -Table $Value)) {
        $rows = $Value[$axis]
        if ($rows -isnot [Collections.IDictionary]) { return $false }
        $names = Get-KeyName -Table $rows
        if ($names.Count -gt 128) { return $false }
        foreach ($name in $names) {
            $row = $rows[$name]
            if (-not (Test-Text -Value $name -Pattern $NamePattern)) { return $false }
            if (-not (Test-KeySet -Value $row -Required @() -Allowed 'code', 'also')) { return $false }
            if ($row.Contains('code') -and -not (Test-Text -Value $row['code'] -Pattern '^0x[0-9A-F]{4}$')) { return $false }
            if ($row.Contains('also')) {
                $also = $row['also']
                if ($also -isnot [object[]] -or $also.Length -gt 16 -or -not (Test-NameList -Value $also)) { return $false }
            }
        }
        if (-not (Test-OwnName -Axis $axis -Rows $rows)) { return $false }
    }
    return $true
}

function Get-ProfileProblem {
    # The first key of a profile that breaks profile.schema.json, or nothing.
    param([Collections.IDictionary]$Document)
    foreach ($key in 'schema', 'name', 'version') { if (-not $Document.Contains($key)) { return 'the profile' } }
    if (-not (Test-WholeNumber -Value $Document['schema']) -or $Document['schema'] -ne 1) { return 'schema' }
    $patterns = [ordered]@{
        name    = '^[a-z0-9][a-z0-9-]{0,62}$'
        version = '^[A-Za-z0-9.-]{1,32}$'
        title   = '^[ -~]{1,200}$'
        source  = '^https://[!-~]{1,192}$'
        extends = '^(cnsa2|cnsa2-strict)$'
    }
    foreach ($key in $patterns.get_Keys()) {
        if ($Document.Contains($key) -and -not (Test-Text -Value $Document[$key] -Pattern $patterns[$key])) { return $key }
    }
    if ($Document.Contains('names') -and -not (Test-NameTable -Value $Document['names'])) { return 'names' }
    foreach ($key in $Axes) { if ($Document.Contains($key) -and -not (Test-AxisDocument -Value $Document[$key])) { return $key } }
    return $null
}

function Test-FullPath {
    # A full path on a drive, with no share, stream, device name or step up.
    param($Value)
    $devices = '\\\\|\\\.\.?(\\|$)|\\([Cc][Oo][Nn]|[Pp][Rr][Nn]|[Aa][Uu][Xx]|[Nn][Uu][Ll]|[Cc][Oo][Mm][0-9]|[Ll][Pp][Tt][0-9])([ .\\]|$)'
    return (Test-Text -Value $Value -Pattern '^[A-Za-z]:\\[ -.0-9;-~]{1,250}$') -and $Value -cnotmatch $devices
}

function Test-State {
    # What the last scan left. One that breaks its schema, names a summary as a check or comes from the future counts as none.
    param($Value, [datetime]$Now)
    if (-not (Test-KeySet -Value $Value -Required 'schema', 'boot', 'full', 'results' -Allowed 'schema', 'boot', 'full', 'results')) { return $false }
    if (-not (Test-WholeNumber -Value $Value['schema']) -or $Value['schema'] -ne 1) { return $false }
    if (-not (Test-Text -Value $Value['boot'] -Pattern '^[!-~]{1,64}$')) { return $false }
    if (-not (Test-Text -Value $Value['full'] -Pattern $TimePattern)) { return $false }
    $results = $Value['results']
    if ($results -isnot [Collections.IDictionary]) { return $false }
    $rows = Get-KeyName -Table $results
    if ($rows.Count -gt 5000) { return $false }
    $fields = 'status_id', 'status_code', 'seen', 'name', 'kind'
    foreach ($row in $rows) {
        if (-not (Test-Text -Value $row -Pattern '^[a-z0-9][a-z0-9._:-]{0,127}/[a-z][a-z0-9-]{0,31}\.(?!summary$)[a-z0-9][a-z0-9-]{0,63}$')) { return $false }
        $was = $results[$row]
        if (-not (Test-KeySet -Value $was -Required $fields -Allowed $fields)) { return $false }
        if (-not (Test-WholeNumber -Value $was['status_id']) -or @(0, 1, 2, 3, 99) -notcontains $was['status_id']) { return $false }
        if (-not (Test-Text -Value $was['status_code'] -Pattern '^[a-z_]{1,32}$') -or -not (Test-Text -Value $was['seen'] -Pattern '^[0-9a-f]{64}$')) { return $false }
        if (-not (Test-Text -Value $was['name'] -Pattern '^[ -~]{0,256}$') -or -not (Test-Text -Value $was['kind'] -Pattern '^(os|service|site)$')) { return $false }
    }
    try { return (ConvertTo-UtcTime -Text $Value['full']) -le $Now }
    catch { return $false }
}

# Names and profiles

function ConvertTo-NameKey {
    # The form in which two spellings of a name are equal.
    param([string]$Name)
    return $Name.ToLowerInvariant() -replace '[-. ]', '_'
}

function Get-NameIndex {
    # Every spelling of every known name, by axis. An earlier document wins over a later one.
    param([object[]]$Documents)
    $index = @{}
    foreach ($axis in $Axes) { $index[$axis] = @{} }
    foreach ($document in $Documents) {
        foreach ($axis in $Axes) {
            $rows = Get-Field -Table $document -Name $axis
            if ($null -eq $rows) { continue }
            foreach ($name in (Get-KeyName -Table $rows)) {
                $row = $rows[$name]
                $spellings = @($name) + (ConvertTo-List -Value (Get-Field -Table $row -Name 'also')) + (ConvertTo-List -Value (Get-Field -Table $row -Name 'code'))
                foreach ($spelling in $spellings) {
                    $key = ConvertTo-NameKey -Name $spelling
                    if (-not $index[$axis].ContainsKey($key)) { $index[$axis][$key] = $name }
                }
            }
        }
    }
    return $index
}

function Get-RsaSize {
    # The size in an RSA key's name, or 0 for any other name.
    param([string]$Name)
    if ((ConvertTo-NameKey -Name $Name) -cmatch '\Arsa_([1-9][0-9]{2,4})\z') { return [int]$Matches[1] }
    return 0
}

function Find-Name {
    # The IANA name for any spelling of it, or nothing.
    param([hashtable]$Index, [string]$Axis, [string]$Name)
    if ($Name -cmatch '[^\x20-\x7E]') { return $null }
    $key = ConvertTo-NameKey -Name $Name
    if ($Axis -ceq 'certificates') {
        $bits = Get-RsaSize -Name $Name
        if ($bits) { return "RSA-$bits" }
    }
    return $Index[$Axis][$key]
}

function ConvertTo-KnownName {
    # Each value by its IANA name or as it was written, once, in the order found.
    param([hashtable]$Index, [string]$Axis, [object[]]$Values)
    $found = @(foreach ($value in $Values) {
            $name = Find-Name -Index $Index -Axis $Axis -Name $value
            if ($null -ne $name) { $name } else { [string]$value }
        })
    return , (Select-Unique -Items $found)
}

function Find-Entry {
    # The entry that takes a name, an RSA entry taking its size or larger.
    param([string]$Name, [object[]]$Entries)
    if (Test-Listed -List $Entries -Text $Name) { return $Name }
    $bits = Get-RsaSize -Name $Name
    if (-not $bits) { return $null }
    $fits = @(foreach ($entry in $Entries) { $size = Get-RsaSize -Name $entry; if ($size -and $size -le $bits) { $size } })
    if ($fits.Count -eq 0) { return $null }
    return "RSA-$(($fits | Measure-Object -Maximum).Maximum)"
}

function Find-AxisEntry {
    # What an axis says of a name, for an RSA key the entry nearest its size.
    param([string]$Name, $Axis)
    return Find-Entry -Name $Name -Entries (@($Axis.Allow) + @($Axis.Until | ForEach-Object { $_.Name }))
}

function Test-Accepted {
    # Whether a name passes today, with a warning or without.
    param([string]$Name, $Axis, [datetime]$Today)
    $entry = Find-AxisEntry -Name $Name -Axis $Axis
    if ($null -eq $entry) { return $false }
    $dated = @($Axis.Until | Where-Object { $_.Name -ceq $entry })
    return $dated.Count -eq 0 -or $Today -le $dated[0].Day
}

function Test-Met {
    # Whether one of the values is the name, or an RSA key of that size or larger.
    param([string]$Name, [object[]]$Values)
    foreach ($value in $Values) { if ($null -ne (Find-Entry -Name $value -Entries @($Name))) { return $true } }
    return $false
}

function Get-KnownName {
    # The IANA name of one entry of a profile, which can't be a name nothing knows.
    param([hashtable]$Index, [string]$Axis, [string]$Name)
    $found = Find-Name -Index $Index -Axis $Axis -Name $Name
    if ($null -eq $found) { Deny-Document -Code 'profile_error' -Message "${Axis}: $(ConvertTo-CleanText -Value $Name -Limit $MaxName) is not a known name" }
    return $found
}

function Read-Axis {
    # One axis of a profile with every name looked up.
    param([string]$Key, $Value, [hashtable]$Index)
    $names = @{ Index = $Index; Axis = $Key }
    $body = if ($Value -is [Collections.IDictionary]) { $Value } else { @{ allow = $Value } }
    $until = @(foreach ($entry in (ConvertTo-List -Value (Get-Field -Table $body -Name 'until'))) {
            [pscustomobject]@{ Name = (Get-KnownName @names -Name $entry['name']); Day = (ConvertTo-Day -Text $entry['date']) }
        })
    $require = @(foreach ($entry in (ConvertTo-List -Value (Get-Field -Table $body -Name 'require'))) {
            if ($entry -is [Collections.IDictionary]) { [pscustomobject]@{ Name = (Get-KnownName @names -Name $entry['name']); Day = (ConvertTo-Day -Text $entry['from']) } }
            else { [pscustomobject]@{ Name = (Get-KnownName @names -Name $entry); Day = $null } }
        })
    $allow = @(foreach ($name in (ConvertTo-List -Value (Get-Field -Table $body -Name 'allow'))) { Get-KnownName @names -Name $name })
    foreach ($group in (@($until | ForEach-Object { $_.Name }) + $allow), @($require | ForEach-Object { $_.Name })) {
        $met = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
        foreach ($name in $group) { if (-not $met.Add($name)) { Deny-Document -Code 'profile_error' -Message "${Key}: $name is there twice" } }
    }
    return [pscustomobject]@{ Allow = $allow; Until = $until; Require = $require }
}

function Merge-DatedName {
    # The first list with the second added. A name in both keeps its place and takes the second's date.
    param([object[]]$Base, [object[]]$More)
    $days = [ordered]@{}
    foreach ($entry in @($Base) + @($More)) { $days[$entry.Name] = $entry.Day }
    $merged = @(foreach ($name in @($days.get_Keys())) { [pscustomobject]@{ Name = $name; Day = $days[$name] } })
    return , $merged
}

function Merge-Axis {
    # The base's axis with more added, whose word on a name wins.
    param($Base, $More)
    $dated = @($More.Until | ForEach-Object { $_.Name })
    $allow = Select-Unique -Items (@($Base.Allow | Where-Object { $dated -cnotcontains $_ }) + @($More.Allow))
    $until = @((Merge-DatedName -Base $Base.Until -More $More.Until) | Where-Object { $allow -cnotcontains $_.Name })
    return [pscustomobject]@{ Allow = $allow; Until = $until; Require = (Merge-DatedName -Base $Base.Require -More $More.Require) }
}

function Add-RequiredName {
    # The axis with each name it requires accepted too.
    param($Axis)
    $allow = @($Axis.Allow)
    foreach ($entry in $Axis.Require) {
        $found = Find-AxisEntry -Name $entry.Name -Axis ([pscustomobject]@{ Allow = $allow; Until = $Axis.Until })
        # The date of a smaller RSA key is no date for the size it requires.
        if ($found -cne $entry.Name -and ($null -eq $found -or $allow -cnotcontains $found)) { $allow += $entry.Name }
    }
    return [pscustomobject]@{ Allow = $allow; Until = $Axis.Until; Require = $Axis.Require }
}

function Read-Profile {
    # The profile a document describes with its base merged in, and the names it can use.
    param([Collections.IDictionary]$Document, [Collections.IDictionary]$BuiltIn, [Collections.IDictionary]$SharedNames)
    $keys = @('schema', 'name', 'version', 'title', 'source', 'extends', 'names') + $Axes
    [string[]]$odd = @((Get-KeyName -Table $Document) | Where-Object { -not (Test-Listed -List $keys -Text $_) })
    if ($odd.Count) {
        [Array]::Sort($odd, [StringComparer]::Ordinal)
        Deny-Document -Code 'profile_error' -Message "$(ConvertTo-CleanText -Value $odd[0] -Limit $MaxName) is not a key of a profile"
    }
    $where = Get-ProfileProblem -Document $Document
    # A 1.0 there would make a copy of a built-in read as another profile.
    if ('the profile', 'schema' -cnotcontains $where) { $Document['schema'] = 1 }
    $name = Get-Field -Table $Document -Name 'name'
    # Of several mistakes a built-in's name comes right after a name that isn't valid.
    if ('the profile', 'schema', 'name' -cnotcontains $where -and $BuiltIn.Contains($name) -and -not [string]::Equals((ConvertTo-JsonText -Value $Document -Sorted), (ConvertTo-JsonText -Value $BuiltIn[$name] -Sorted))) {
        Deny-Document -Code 'profile_error' -Message "name: $name is a built-in profile's"
    }
    if ($where) { Deny-Document -Code 'profile_error' -Message "$where is not valid" }
    $ownNames = Get-Field -Table $Document -Name 'names' -Default @{}
    $index = Get-NameIndex -Documents $SharedNames, $ownNames
    $base = Get-Field -Table $Document -Name 'extends'
    if ($null -ne $base -and -not $BuiltIn.Contains($base)) { Deny-Document -Code 'profile_error' -Message "extends: $base is not a built-in profile" }
    $under = if ($null -ne $base) { $BuiltIn[$base] } else { @{} }
    $merged = @{}
    foreach ($key in $Axes) { if ($under.Contains($key)) { $merged[$key] = Read-Axis -Key $key -Value $under[$key] -Index $index } }
    foreach ($key in $Axes) {
        if (-not $Document.Contains($key)) { continue }
        $value = $Document[$key]
        $axis = Read-Axis -Key $key -Value $value -Index $index
        $replaces = $value -is [Collections.IDictionary] -and (Get-Field -Table $value -Name 'replace' -Default $false)
        $merged[$key] = if ($replaces -or -not $merged.ContainsKey($key)) { $axis } else { Merge-Axis -Base $merged[$key] -More $axis }
    }
    foreach ($key in @($merged.get_Keys())) { $merged[$key] = Add-RequiredName -Axis $merged[$key] }
    return [pscustomobject]@{ Name = $name; Version = $Document['version']; Axes = $merged; OwnNames = $ownNames; Index = $index }
}

function Get-ProfileHash {
    # SHA-256 of the lists and names, the same in every reporter.
    param($Reporting)
    $lines = New-Object 'Collections.Generic.List[string]'
    $lines.Add("$($Reporting.Name) $($Reporting.Version)")
    foreach ($key in $Axes) {
        $rows = Get-Field -Table $Reporting.OwnNames -Name $key
        if ($null -eq $rows) { continue }
        [string[]]$names = Get-KeyName -Table $rows
        [Array]::Sort($names, [StringComparer]::Ordinal)
        foreach ($name in $names) {
            $also = @(foreach ($other in (ConvertTo-List -Value (Get-Field -Table $rows[$name] -Name 'also'))) { ConvertTo-NameKey -Name $other }) -join ','
            $lines.Add("$key name $(ConvertTo-NameKey -Name $name) $(Get-Field -Table $rows[$name] -Name 'code' -Default '-') $also")
        }
    }
    foreach ($key in $Axes) {
        if (-not $Reporting.Axes.ContainsKey($key)) { continue }
        $axis = $Reporting.Axes[$key]
        if (-not ($axis.Allow.Count -or $axis.Until.Count -or $axis.Require.Count)) { $lines.Add("$key takes nothing") }
        foreach ($name in $axis.Allow) { $lines.Add("$key allow $name") }
        foreach ($entry in $axis.Until) { $lines.Add("$key until $($entry.Name) $(Format-Day -Day $entry.Day)") }
        foreach ($entry in $axis.Require) { $lines.Add("$key require $($entry.Name) $(if ($null -eq $entry.Day) { '-' } else { Format-Day -Day $entry.Day })") }
    }
    return Get-Sha256 -Text ($lines -join "`n")
}

# The judge

function Get-Verdict {
    param([string]$Result, [string]$Code, [string]$Detail = '', [string]$Found = '', [string]$Wanted = '', [string]$Live = '')
    return [pscustomobject]@{ Result = $Result; Code = $Code; Detail = $Detail; Found = $Found; Wanted = $Wanted; Outside = ''; Until = ''; Live = $Live; Lines = '' }
}

function Add-VerdictLine {
    # A line of the word for each text, by its length so no two lists read the same.
    param($Verdict, [string]$Word, [object[]]$Texts)
    foreach ($text in $Texts) { $Verdict.Lines += "$Word $([Text.Encoding]::UTF8.GetByteCount([string]$text)):$text`n" }
}

function Get-UnreadableCode {
    param([Collections.IDictionary]$Fact)
    if ($Fact.Contains('unreadable')) { return $Fact['unreadable'] }
    if ($Fact.Contains('values') -and @($Fact['values']).Count -gt $MaxValues) { return 'too_large' }
    return $null
}

function Get-Grade {
    # Names sorted by what the axis says of each.
    param([object[]]$Found, [string]$Key, $Axis, [hashtable]$Index, [datetime]$Today)
    $refused = @(); $expired = @(); $unknown = @(); $dated = @()
    foreach ($name in $Found) {
        if ($null -eq (Find-Name -Index $Index -Axis $Key -Name $name)) { $unknown += $name; continue }
        $entry = Find-AxisEntry -Name $name -Axis $Axis
        if ($null -eq $entry) { $refused += $name; continue }
        $until = @($Axis.Until | Where-Object { $_.Name -ceq $entry })
        if ($until.Count -eq 0) { continue }
        if ($Today -gt $until[0].Day) { $expired += $name }
        else { $dated += [pscustomobject]@{ Name = $name; Day = $until[0].Day } }
    }
    return [pscustomobject]@{ Refused = $refused; Expired = $expired; Unknown = $unknown; Dated = $dated }
}

function Test-VersionLimit {
    # Whether no setting of the installed version meets the profile.
    param([Collections.IDictionary]$Fact, [string]$Key, $Axis, [hashtable]$Index, [object[]]$Absent, [datetime]$Today)
    if (Get-Field -Table $Fact -Name 'fixed' -Default $false) { return $true }
    if (-not $Fact.Contains('available')) { return $false }
    $available = ConvertTo-KnownName -Index $Index -Axis $Key -Values $Fact['available']
    $fits = @($available | Where-Object { Test-Accepted -Name $_ -Axis $Axis -Today $Today })
    if ($fits.Count -eq 0) { return $true }
    foreach ($name in $Absent) { if (-not (Test-Met -Name $name -Values $fits)) { return $true } }
    return $false
}

function Measure-AxisFact {
    # Judges one TLS fact, with the live tests of it where there were any. In part says another fact has more that wasn't read, so no name counts as missing.
    param([Collections.IDictionary]$Fact, $Live, [string]$Key, $Reporting, [datetime]$Today, [bool]$InPart)
    if (-not $Reporting.Axes.ContainsKey($Key)) { return Get-Verdict -Result 'other' -Code 'not_in_profile' -Detail 'the profile sets nothing for it' }
    $axis = $Reporting.Axes[$Key]
    $index = $Reporting.Index
    $names = @{ Index = $index; Axis = $Key }
    $wanted = Join-Name -Items (@($axis.Allow) + @($axis.Until | ForEach-Object { "$($_.Name) until $(Format-Day -Day $_.Day)" }))
    $off = Get-Field -Table $Fact -Name 'off' -Default $false
    $cut = if ($Live) { $Live.Cut }
    $tested = $Live -and $null -ne $Live.Values
    $why = Get-UnreadableCode -Fact $Fact
    if ($null -eq $why -and -not $off -and @($Fact['values']).Count -eq 0) { $why = 'not_set' }
    $readable = $null -eq $why
    $values = @()
    if ($readable) { $values = ConvertTo-KnownName @names -Values (Get-Field -Table $Fact -Name 'values' -Default @()) }
    $seen = @()
    if ($tested) { $seen = ConvertTo-KnownName @names -Values $Live.Values }
    $listed = @()
    if ($Live) { $listed = ConvertTo-KnownName @names -Values $Live.Listed }
    $extra = @($seen | Where-Object { -not (Test-Listed -List $values -Text $_) -and -not (Test-Listed -List $listed -Text $_) })
    $refused = @(if ($Key -ceq 'versions' -and $tested -and -not $cut) { $values | Where-Object { (Test-Listed -List $AskedVersions -Text $_) -and -not (Test-Listed -List $seen -Text $_) } })
    # What one address does says nothing of the one that didn't answer.
    $state = if (-not $Live) { '' }
    elseif (-not $tested) { 'failed' }
    elseif (-not $readable) { 'only' }
    elseif ($cut -and -not $extra.Count) { 'failed' }
    elseif ($extra.Count -or $refused.Count) { 'differs' }
    else { 'agrees' }
    if (-not $readable) {
        $verdict = Get-Verdict -Result 'unknown' -Code $why -Detail $UnreadableReasons[$why] -Found (Join-Name -Items (ConvertTo-ShownName -Names $seen)) -Wanted $wanted
        Add-VerdictLine -Verdict $verdict -Word 'unread' -Texts $why
    }
    elseif ($values.Count -eq 0 -and $extra.Count -eq 0) { return Get-Verdict -Result 'other' -Code 'tls_off' -Detail 'TLS is off' -Wanted $wanted -Live $state }
    else {
        $shown = @(foreach ($name in (ConvertTo-ShownName -Names $values)) { if (Test-Listed -List $refused -Text $name) { "$name (refused)" } else { $name } })
        $shown += @(foreach ($name in (ConvertTo-ShownName -Names $extra)) { "$name (live)" })
        $verdict = Get-Verdict -Result 'pass' -Code 'met' -Found (Join-Name -Items $shown) -Wanted $wanted
    }
    $verdict.Live = $state
    $both = Get-Grade -Found (@($values) + $extra) -Key $Key -Axis $axis -Index $index -Today $Today
    # A service that takes TLS with it off in the config runs with an older one.
    $inUse = if ($off) { , $seen } else { , $values }
    # A name the version doesn't have does nothing in its config.
    $has = $inUse
    if ($Fact.Contains('available')) { $has = ConvertTo-KnownName @names -Values $Fact['available'] }
    $working = @($inUse | Where-Object { Test-Listed -List $has -Text $_ })
    $whole = $readable -and -not $InPart -and -not ($off -and $cut)
    $missing = @($axis.Require | Where-Object { $whole -and -not (Test-Met -Name $_.Name -Values $working) })
    $absent = @($missing | Where-Object { $null -eq $_.Day -or $Today -ge $_.Day } | ForEach-Object { $_.Name })
    $outside = @($both.Refused) + @($both.Expired)
    $verdict.Outside = Join-Name -Items $outside
    Add-VerdictLine -Verdict $verdict -Word 'value' -Texts $values
    Add-VerdictLine -Verdict $verdict -Word 'live' -Texts $extra
    Add-VerdictLine -Verdict $verdict -Word 'refused' -Texts $refused
    Add-VerdictLine -Verdict $verdict -Word 'outside' -Texts $outside
    Add-VerdictLine -Verdict $verdict -Word 'missing' -Texts $absent
    if ($outside.Count -or $absent.Count) {
        $parts = @()
        if ($both.Refused.Count) { $parts += "not allowed: $(Join-Name -Items $both.Refused -Limit $MaxPart)" }
        if ($both.Expired.Count) { $parts += "no longer allowed: $(Join-Name -Items $both.Expired -Limit $MaxPart)" }
        if ($absent.Count) { $parts += "missing: $(Join-Name -Items $absent -Limit $MaxPart)" }
        $inConfig = $absent.Count -or @($outside | Where-Object { Test-Listed -List $values -Text $_ }).Count
        $verdict.Result = 'fail'
        if (Test-VersionLimit -Fact $Fact -Key $Key -Axis $axis -Index $index -Absent $absent -Today $Today) {
            $verdict.Code = 'version_limit'
            $parts += 'this version has no setting that meets the profile'
        }
        elseif ($readable -and ($off -or -not $inConfig)) {
            $verdict.Code = 'live_differs'
            $parts += if ($off) { 'TLS is off in the config and on in the running service' } else { 'the config does not show it, the running service does' }
        }
        else { $verdict.Code = if ($both.Refused.Count) { 'not_allowed' } elseif ($both.Expired.Count) { 'expired' } else { 'missing' } }
        if (-not $readable) { $parts += 'seen by the live test alone, as the config was not read' }
        $verdict.Detail = Join-Name -Items $parts -Limit $MaxDetail
    }
    elseif ($off -and $cut) {
        $verdict.Result = 'unknown'
        $verdict.Code = $cut
        $verdict.Detail = "TLS is off in the config, the running service takes it and its live test didn't end"
    }
    elseif ($readable -and $both.Unknown.Count) {
        $verdict.Result = 'unknown'
        $verdict.Code = 'unrecognized'
        $verdict.Detail = "not recognised: $(Join-Name -Items (ConvertTo-ShownName -Names $both.Unknown) -Limit $MaxPart)"
    }
    elseif ($readable -and ($both.Dated.Count -or $missing.Count)) {
        $lastDays = @($both.Dated | ForEach-Object { $_.Day }) + @($missing | ForEach-Object { $_.Day.AddDays(-1) })
        $verdict.Until = Format-Day -Day ($lastDays | Sort-Object | Select-Object -First 1)
        $parts = @($both.Dated | ForEach-Object { "$($_.Name) until $(Format-Day -Day $_.Day)" }) + @($missing | ForEach-Object { "$($_.Name) needed from $(Format-Day -Day $_.Day)" })
        $verdict.Result = 'warn'
        $verdict.Code = 'allowed_until'
        $verdict.Detail = Join-Name -Items $parts -Limit $MaxDetail
    }
    return $verdict
}

# Records

function Format-Record {
    # The fields a check record and a summary share.
    param([Collections.IDictionary]$Scan, [Collections.IDictionary]$Reference, [string]$Target, [string]$Control, [string]$Title, [string]$Reason, $Verdict, [int]$Severity, [string]$Said, [bool]$First)
    $activity = if ($Verdict.Code -ceq 'removed') { 3 } elseif ($First) { 1 } else { 2 }
    $device = $Scan['device']
    $product = [ordered]@{ vendor_name = 'HyperI' }
    foreach ($key in (Get-KeyName -Table $Scan['product'])) { $product[$key] = $Scan['product'][$key] }
    return [ordered]@{
        activity_id  = $activity
        category_uid = 2
        class_name   = 'Compliance Finding'
        class_uid    = 2003
        type_uid     = 200300 + $activity
        time         = Format-Time -Time (ConvertTo-UtcTime -Text $Scan['now'])
        severity_id  = $Severity
        message      = ConvertTo-CleanText -Value $Said -Limit $MaxText
        metadata     = [ordered]@{ version = '1.10.0'; product = $product }
        device       = $device
        finding_info = [ordered]@{ uid = "$($device['hostname'].ToLowerInvariant())/$($device['uid'])/$Target/$Control"; title = $Title }
        compliance   = [ordered]@{
            control       = $Control
            standards     = @($Reference['name'])
            status_id     = $StatusIds[$Verdict.Result]
            status        = $StatusNames[$Verdict.Result]
            status_code   = $Verdict.Code
            status_detail = $Verdict.Detail
        }
        profile      = $Reference
        report       = [ordered]@{ schema = 1; reason = $Reason; scan_uid = $Scan['scan_uid']; checker_hash = $Scan['checker_hash'] }
    }
}

function Get-Severity {
    # Lost says the last scan could still tell, which makes an unknown matter as much as a failure. A not_set never does, as a Windows update can give it on every host at once.
    param([Collections.IDictionary]$Check, $Verdict, [bool]$Lost)
    $failed = $Severities[(Get-Field -Table $Check -Name 'severity' -Default 'high')]
    switch ($Verdict.Result) {
        'fail' { return $failed }
        'warn' { return 2 }
        'unknown' { if ($Lost -and $Verdict.Code -cne 'not_set') { return $failed } else { return 2 } }
    }
    return 1
}

function Format-CheckRecord {
    # One check on one target.
    param([Collections.IDictionary]$Scan, [Collections.IDictionary]$Reference, [Collections.IDictionary]$Check, [Collections.IDictionary]$Target, [string]$Method, [string]$Reason, $Verdict, [int]$Severity = 1, [bool]$First)
    $lead = "$($Target['name']), $($Check['title']): "
    $said = switch ($Verdict.Result) {
        'pass' { "${lead}meets $($Reference['name'])" }
        'warn' { "${lead}meets $($Reference['name']) for now ($($Verdict.Detail))" }
        'fail' { "${lead}does not meet $($Reference['name']) ($($Verdict.Detail))" }
        'unknown' { "${lead}could not be checked ($($Verdict.Detail))" }
        'other' { if ($Verdict.Code -ceq 'removed') { "${lead}is no longer checked" } else { "${lead}does not apply ($($Verdict.Detail))" } }
    }
    $record = Format-Record -Scan $Scan -Reference $Reference -Target $Target['id'] -Control $Check['id'] -Title $Check['title'] -Reason $Reason -Verdict $Verdict -Severity $Severity -Said $said -First $First
    $shown = [ordered]@{}
    foreach ($key in 'id', 'name', 'kind', 'version', 'path', 'role') { $shown[$key] = ConvertTo-CleanText -Value (Get-Field -Table $Target -Name $key -Default '') }
    $record['target'] = $shown
    $record['check'] = [ordered]@{ found = $Verdict.Found; wanted = $Verdict.Wanted; outside = $Verdict.Outside; until = $Verdict.Until; method = $Method; live = $Verdict.Live }
    return $record
}

function Format-Summary {
    # The record that closes the scan, or says why there was none.
    param([Collections.IDictionary]$Scan, [Collections.IDictionary]$Reference, [string]$Title, [bool]$Start, $Verdict, [Collections.IDictionary]$Counts, [string]$Said, [int]$Severity = 4)
    $reason = if ($Start) { 'start' } else { 'interval' }
    $record = Format-Record -Scan $Scan -Reference $Reference -Target 'summary' -Control "$($Scan['set']).summary" -Title "$Title summary" -Reason $reason -Verdict $Verdict -Severity $Severity -Said $Said -First $Start
    $record['report']['interval_secs'] = $Scan['interval_secs']
    foreach ($key in (Get-KeyName -Table $Counts)) { $record['report'][$key] = $Counts[$key] }
    return $record
}

function Format-Refusal {
    # The one record of a run that checked nothing. It repeats nothing it could not trust: no profile, no hash, no state.
    param([Collections.IDictionary]$Scan, [string]$Code, [string]$Why)
    $counts = [ordered]@{ checks = 0 }
    foreach ($name in $Counted.get_Values()) { $counts[$name] = 0 }
    $said = ConvertTo-CleanText -Value $Why -Limit $MaxDetail
    $verdict = Get-Verdict -Result 'unknown' -Code $Code -Detail $said
    $reference = [ordered]@{ name = ''; version = ''; hash = '' }
    $record = Format-Summary -Scan $Scan -Reference $reference -Title $SetTitle -Start $false -Verdict $verdict -Counts $counts -Said "${SetTitle}: nothing was checked, as $said"
    $record['report']['checker_hash'] = ''
    return $record
}

function Test-Worse {
    # Whether a verdict counts over another on the same target and check. A not_set is the least of the unknowns, and the first date the worst of the warnings.
    param($Verdict, $Than)
    $ahead = $Worse.IndexOf($Verdict.Result) - $Worse.IndexOf($Than.Result)
    if ($ahead) { return $ahead -gt 0 }
    if (($Verdict.Code -ceq 'not_set') -ne ($Than.Code -ceq 'not_set')) { return $Than.Code -ceq 'not_set' }
    if (-not $Verdict.Until -or -not $Than.Until) { return $Than.Until -and -not $Verdict.Until }
    return [string]::CompareOrdinal($Verdict.Until, $Than.Until) -lt 0
}

function Get-FactSide {
    # What a fact is about: a check on one side of one version of a library or service.
    param([Collections.IDictionary]$Fact)
    $target = $Fact['target']
    return @($target['id'], $Fact['check'], (Get-Field -Table $target -Name 'role' -Default ''), (Get-Field -Table $target -Name 'version' -Default '')) -join '/'
}

function Get-JudgedFact {
    # Each target and check once, with its worst fact, the verdict on it and a line for each thing any fact found.
    param([object[]]$Facts, [Collections.IDictionary]$Checks, $Reporting, [datetime]$Today)
    $config = @($Facts | Where-Object { $_['method'] -cne 'live' })
    # Every value any live test saw, as each may have asked another address.
    $tested = @{}
    foreach ($fact in $Facts) {
        if ($fact['method'] -cne 'live') { continue }
        $key = "$($fact['target']['id'])/$($fact['check'])"
        if (-not $tested.ContainsKey($key)) { $tested[$key] = [pscustomobject]@{ Values = $null; Cut = $null; Listed = @() } }
        $why = Get-UnreadableCode -Fact $fact
        if ($null -eq $why) { $tested[$key].Values = @($tested[$key].Values | Where-Object { $null -ne $_ }) + (Get-Field -Table $fact -Name 'values' -Default @()) }
        elseif (-not $tested[$key].Cut) { $tested[$key].Cut = $why }
    }
    # Each side of each library or service with a part that wasn't read.
    $inPart = @()
    foreach ($fact in $config) {
        $key = "$($fact['target']['id'])/$($fact['check'])"
        if (Get-UnreadableCode -Fact $fact) { $inPart += Get-FactSide -Fact $fact }
        elseif ($tested.ContainsKey($key)) { $tested[$key].Listed += (Get-Field -Table $fact -Name 'values' -Default @()) }
    }
    $worst = New-Object Collections.Specialized.OrderedDictionary ([StringComparer]::Ordinal)
    foreach ($fact in $config) {
        if (-not $Checks.Contains($fact['check'])) { continue }
        $check = $Checks[$fact['check']]
        $key = "$($fact['target']['id'])/$($fact['check'])"
        $axis = $check['want']['profile']
        $verdict = Measure-AxisFact -Fact $fact -Live $tested[$key] -Key $axis -Reporting $Reporting -Today $Today -InPart (Test-Listed -List $inPart -Text (Get-FactSide -Fact $fact))
        $lines = "code $($verdict.Code.Length):$($verdict.Code)`n$($verdict.Lines)"
        if ($worst.Contains($key)) { $lines = $worst[$key].Lines + $lines }
        if (-not $worst.Contains($key) -or (Test-Worse -Verdict $verdict -Than $worst[$key].Verdict)) {
            $worst[$key] = [pscustomobject]@{ Key = $key; Fact = $fact; Check = $check; Verdict = $verdict; Lines = '' }
        }
        $worst[$key].Lines = $lines
    }
    $judged = @(foreach ($item in $worst.get_Values()) { $item })
    return , $judged
}

function Invoke-Judge {
    <#
    .SYNOPSIS
    The records one scan sends, and the state the next scan needs.

    .DESCRIPTION
    Takes facts, a profile, the time and the last state, laid out as a test case in shared/compliance/cases.
    It reads nothing and runs nothing. Problem says why a site's own profile could not be read.
    #>
    param([Collections.IDictionary]$Scan, [Collections.IDictionary]$Shared, [string]$Problem = '')
    if ($Scan.Contains('untrusted')) {
        # A long path is cut, never the reason.
        $words = $TrustWords[$Scan['untrusted']['why']]
        $why = "$(ConvertTo-CleanText -Value $Scan['untrusted']['path'] -Limit ($MaxDetail - $words.Length - 1)) $words"
        return [pscustomobject]@{ Records = @(Format-Refusal -Scan $Scan -Code 'untrusted' -Why $why); State = Get-Field -Table $Scan -Name 'state' }
    }
    $now = ConvertTo-UtcTime -Text $Scan['now']
    $before = Get-Field -Table $Scan -Name 'state'
    if (-not (Test-State -Value $before -Now $now)) { $before = $null }
    $start = $null -eq $before -or $before['boot'] -cne $Scan['boot']
    $title = Get-Field -Table $Shared['checks']['sets'] -Name $Scan['set'] -Default $Scan['set']
    $counts = [ordered]@{ checks = 0 }
    foreach ($name in $Counted.get_Values()) { $counts[$name] = 0 }
    $document = Get-Field -Table $Scan -Name 'profile' -Default ([ordered]@{ schema = 1; name = $Scan['set']; version = '0' })
    $known = $document -isnot [string] -or $Shared['profiles'].Contains($document)
    if ($document -is [string]) { $document = Get-Field -Table $Shared['profiles'] -Name $document -Default ([ordered]@{ name = $document }) }
    try {
        if ($Problem) { Deny-Document -Code 'profile_error' -Message $Problem }
        if (-not $known) { Deny-Document -Code 'profile_error' -Message 'this reporter has no profile of that name' }
        $reporting = Read-Profile -Document $document -BuiltIn $Shared['profiles'] -SharedNames $Shared['names']
    }
    catch {
        $code = $_.Exception.Data['code']
        if (-not $code) { throw }
        $why = $_.Exception.Message
        $label = Format-Label -Value (Get-Field -Table $document -Name 'name') -Limit $MaxName
        $reference = [ordered]@{ name = $label; version = Format-Label -Value (Get-Field -Table $document -Name 'version') -Limit 32; hash = '' }
        $verdict = Get-Verdict -Result 'unknown' -Code $code -Detail (ConvertTo-CleanText -Value $why -Limit $MaxDetail)
        $summary = Format-Summary -Scan $Scan -Reference $reference -Title $title -Start $start -Verdict $verdict -Counts $counts -Said "${title}: nothing was checked, as profile $label can't be used ($why)"
        return [pscustomobject]@{ Records = @($summary); State = $before }
    }
    $reference = [ordered]@{ name = $reporting.Name; version = $reporting.Version; hash = Get-ProfileHash -Reporting $reporting }
    $checks = New-Object Collections.Specialized.OrderedDictionary ([StringComparer]::Ordinal)
    foreach ($check in $Shared['checks']['checks']) { $checks[$check['id']] = $check }
    $old = if ($null -ne $before) { $before['results'] } else { @{} }
    $daily = -not $start -and ($now - (ConvertTo-UtcTime -Text $before['full'])).TotalHours -ge 24
    $sent = New-Object 'Collections.Generic.List[object]'
    $results = New-Object Collections.Specialized.OrderedDictionary ([StringComparer]::Ordinal)
    $worst = 'other'
    $highest = 1
    foreach ($item in (Get-JudgedFact -Facts $Scan['facts'] -Checks $checks -Reporting $reporting -Today $now.Date)) {
        $verdict = $item.Verdict
        $target = $item.Fact['target']
        $counts['checks']++
        $counts[$Counted[$verdict.Result]]++
        if ($Worse.IndexOf($verdict.Result) -gt $Worse.IndexOf($worst)) { $worst = $verdict.Result }
        $result = [ordered]@{
            status_id   = $StatusIds[$verdict.Result]
            status_code = $verdict.Code
            seen        = Get-Sha256 -Text $item.Lines
            name        = ConvertTo-CleanText -Value $target['name']
            kind        = $target['kind']
        }
        $results[$item.Key] = $result
        $was = Get-Field -Table $old -Name $item.Key -Default @{}
        $severity = Get-Severity -Check $item.Check -Verdict $verdict -Lost ((Get-Field -Table $was -Name 'status_id' -Default 0) -ne 0)
        $highest = [Math]::Max($highest, $severity)
        $reason = if ($start) { 'start' } elseif ($daily) { 'daily' } else { '' }
        if (-not $start) {
            foreach ($key in 'status_id', 'status_code', 'seen') {
                if ([string](Get-Field -Table $was -Name $key -Default '') -cne [string]$result[$key]) { $reason = 'change' }
            }
        }
        if ($reason) {
            $sent.Add((Format-CheckRecord -Scan $Scan -Reference $reference -Check $item.Check -Target $target -Method $item.Fact['method'] -Reason $reason -Verdict $verdict -Severity $severity -First ($start -or $was.Count -eq 0)))
        }
    }
    [string[]]$rows = Get-KeyName -Table $old
    [Array]::Sort($rows, [StringComparer]::Ordinal)
    foreach ($row in $rows) {
        if ($results.Contains($row)) { continue }
        $targetId, $checkId = $row.Split('/')
        $gone = [ordered]@{ id = $targetId; name = $old[$row]['name']; kind = $old[$row]['kind'] }
        $check = Get-Field -Table $checks -Name $checkId -Default ([ordered]@{ id = $checkId; title = $checkId })
        $verdict = Get-Verdict -Result 'other' -Code 'removed' -Detail 'it is no longer there to check'
        $sent.Add((Format-CheckRecord -Scan $Scan -Reference $reference -Check $check -Target $gone -Method '' -Reason $(if ($start) { 'start' } else { 'change' }) -Verdict $verdict))
    }
    $said = "$title, $($reporting.Name): $($counts['checks']) checked, $($counts['passed']) passed, $($counts['warned']) warned, $($counts['failed']) failed, $($counts['unreadable']) could not be checked, $($counts['not_in_use']) not applicable"
    $closing = switch ($worst) { 'pass' { 'met' } 'other' { 'none_apply' } default { $worst } }
    $summary = Format-Summary -Scan $Scan -Reference $reference -Title $title -Start $start -Verdict (Get-Verdict -Result $worst -Code $closing) -Counts $counts -Said $said -Severity $highest
    $sent.Add($summary)
    $full = if ($start -or $daily) { $summary['time'] } else { $before['full'] }
    $state = [ordered]@{ schema = 1; boot = $Scan['boot']; full = $full; results = $results }
    return [pscustomobject]@{ Records = $sent.ToArray(); State = $state }
}

# The reader

function Get-UntrustedSid {
    # Each account that can use a right in the mask, or owns the object, and is not on the list.
    param([string]$Sddl, [int]$Mask, [string[]]$Trusted)
    $descriptor = New-Object Security.AccessControl.RawSecurityDescriptor($Sddl)
    if ($null -eq $descriptor.Owner) { return 'no owner' }
    if ($Trusted -cnotcontains $descriptor.Owner.Value) { $descriptor.Owner.Value }
    if ($null -eq $descriptor.DiscretionaryAcl) { return 'S-1-1-0' }
    foreach ($ace in $descriptor.DiscretionaryAcl) {
        if ($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
        if ($ace -isnot [Security.AccessControl.QualifiedAce]) { return 'an entry of an unknown type' }
        if ($ace.AceQualifier -ne [Security.AccessControl.AceQualifier]::AccessAllowed -or -not ($ace.AccessMask -band $Mask)) { continue }
        if ($Trusted -cnotcontains $ace.SecurityIdentifier.Value) { $ace.SecurityIdentifier.Value }
    }
}

function Open-MachineKey {
    param([string]$Path)
    $hive = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    try { return $hive.OpenSubKey($Path) }
    finally { $hive.Dispose() }
}

function Test-KeyTrust {
    # Whether no account can use a right in the mask on a key, bar administrators and those Windows itself lets write it.
    param([Microsoft.Win32.RegistryKey]$Key, [string]$Path, [int]$Mask, [string[]]$AlsoTrusted = @())
    $trusted = $AdminSids + $AlsoTrusted
    if ("$Path\".StartsWith("$LocalKey\", [StringComparison]::Ordinal)) { $trusted += $StockWriters[$LocalKey] }
    elseif ($Path -ceq $WindowsKey) { $trusted += $StockWriters[$WindowsKey] }
    $sddl = $Key.GetAccessControl($AclSections).GetSecurityDescriptorSddlForm($AclSections)
    return @(Get-UntrustedSid -Sddl $sddl -Mask $Mask -Trusted $trusted).Count -eq 0
}

function Read-MachineValue {
    # A registry value, or why it can't be used. .NET follows a link without saying so, so no other account may be able to put one in any key on the way.
    # For a key that is not there the nearest one above is checked, as whoever writes that could add it.
    param([string]$Path, [string]$Name, [string[]]$AlsoTrusted = @())
    $result = [pscustomobject]@{ Set = $false; Value = $null; Problem = '' }
    $key = $null
    $at = ''
    $safe = $true
    try {
        foreach ($part in $Path.Split('\')) {
            if ($null -ne $key) { $safe = Test-KeyTrust -Key $key -Path $at -Mask $KeyAboveMask }
            if (-not $safe) { break }
            $below = if ($at) { "$at\$part" } else { $part }
            $next = Open-MachineKey -Path $below
            if ($null -eq $next) { break }
            if ($null -ne $key) { $key.Dispose() }
            $key = $next
            $at = $below
        }
        $there = $at -ceq $Path
        $also = @(if ($there) { $AlsoTrusted })
        if (-not $safe -or -not (Test-KeyTrust -Key $key -Path $at -Mask $KeyWriteMask -AlsoTrusted $also)) { $result.Problem = 'untrusted' }
        elseif ($there) {
            $value = $key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $result.Set = $null -ne $value
            $result.Value = $value
        }
    }
    catch {
        $cause = $_.Exception.GetBaseException()
        $denied = $cause -is [Security.SecurityException] -or $cause -is [UnauthorizedAccessException]
        $result.Problem = if ($denied) { 'permission_denied' } else { 'error' }
    }
    finally { if ($null -ne $key) { $key.Dispose() } }
    return $result
}

function Format-Fact {
    param([Collections.IDictionary]$Target, [string]$Check, [string]$Method, [string]$Key, $Value, [string[]]$Available)
    $fact = [ordered]@{ target = $Target; check = $Check; method = $Method; $Key = $Value }
    if ($Available) { $fact['available'] = $Available }
    return $fact
}

function Get-VersionDefault {
    # Each version a Windows build has and whether it is on when nothing is set, from Microsoft's protocol table and MS-TLSP. $null is not published.
    param([int]$Build)
    $on = [ordered]@{}
    if ($Build -lt 9200) { return $on }
    if ($Build -lt 14393) { $on['SSL 2.0'] = $false }
    $on['SSL 3.0'] = $Build -lt 14393
    $older = if ($Build -le 26100) { $true } else { $null }
    $on['TLS 1.0'] = $older
    $on['TLS 1.1'] = $older
    $on['TLS 1.2'] = $true
    if ($Build -ge 20348) { $on['TLS 1.3'] = $true }
    return $on
}

function Get-VersionFact {
    # The versions one side can use. Enabled = 0 or DisabledByDefault = 1 turns one off, whatever the other says and whatever an application asks for.
    param([Collections.IDictionary]$Target, [int]$Build, [Collections.IDictionary]$Settings)
    $say = @{ Target = $Target; Check = 'tls.versions'; Method = 'default' }
    $defaults = Get-VersionDefault -Build $Build
    $names = Get-KeyName -Table $defaults
    $values = @()
    $unknown = $names.Count -eq 0
    foreach ($name in $names) {
        $on = $defaults[$name]
        foreach ($setting in 'Enabled', 'DisabledByDefault') {
            $read = $Settings["$name $setting"]
            if ($read.Problem) { return Format-Fact @say -Key 'unreadable' -Value $read.Problem }
            if (-not $read.Set) { continue }
            if ($read.Value -isnot [int]) { return Format-Fact @say -Key 'unreadable' -Value 'error' }
            $say['Method'] = 'registry'
            if ($setting -ceq 'Enabled') { $on = $read.Value -ne 0 }
            elseif ($read.Value -ne 0) { $on = $false }
            elseif (-not $Settings["$name Enabled"].Set) { $on = $true }
        }
        if ($null -eq $on) { $unknown = $true }
        elseif ($on) { $values += $name }
    }
    if ($unknown) { Format-Fact @say -Key 'unreadable' -Value 'not_set' }
    if ($values.Count) { Format-Fact @say -Key 'values' -Value $values -Available $names }
    elseif (-not $unknown) { Format-Fact @say -Key 'off' -Value $true }
}

function Split-NameList {
    # A policy has its list as one text with commas, and Windows its own as one text a name.
    param($Value)
    if ($Value -isnot [string] -and $Value -isnot [string[]]) { return $null }
    $names = @(foreach ($part in $Value) { foreach ($name in $part.Split(',')) { if ($name.Trim()) { $name.Trim() } } })
    return , $names
}

function Get-SchannelTarget {
    param([Collections.IDictionary]$Names, [string]$Version, [string]$Path, [string]$Role = '')
    return [ordered]@{ id = 'os-schannel'; name = $Names['os-schannel']; kind = 'os'; version = $Version; path = "HKLM\$Path"; role = $Role }
}

function Get-ListFact {
    # One of Schannel's lists. A group policy takes the place of the default.
    param([Collections.IDictionary]$Names, [string]$Version, [string]$Check, [string]$Table, [string]$Name, [string[]]$Available)
    foreach ($root in $PolicyKey, $DefaultKey) {
        $path = "$root\$Table"
        $read = Read-MachineValue -Path $path -Name $Name
        if ($read.Set -or $read.Problem) { break }
    }
    $say = @{ Target = Get-SchannelTarget -Names $Names -Version $Version -Path $path; Check = $Check; Method = 'registry' }
    if ($read.Problem) { return Format-Fact @say -Key 'unreadable' -Value $read.Problem }
    if (-not $read.Set) { return Format-Fact @say -Key 'unreadable' -Value 'not_set' }
    if (($read.Value -join ',').Length -gt $MaxListText) { return Format-Fact @say -Key 'unreadable' -Value 'too_large' }
    $values = Split-NameList -Value $read.Value
    if ($null -eq $values) { return Format-Fact @say -Key 'unreadable' -Value 'error' }
    return Format-Fact @say -Key 'values' -Value $values -Available $Available
}

function Get-WindowsVersion {
    # The build, the full version and a name with the release in it. Windows 11 still calls itself Windows 10 in the registry.
    $read = @{}
    foreach ($name in 'UBR', 'ProductName', 'DisplayVersion') { $read[$name] = (Read-MachineValue -Path $WindowsKey -Name $name).Value }
    $build = [Environment]::OSVersion.Version.Build
    $name = if ([string]$read['ProductName'] -match '\AWindows (Server )?[\w.]+( R2)?') { $Matches[0] } else { 'Windows' }
    if ($name -notlike 'Windows Server*') {
        if ($build -ge 22000) { $name = 'Windows 11' }
        $name = "$name $($read['DisplayVersion'])".Trim()
    }
    $update = if ($read['UBR'] -is [int]) { $read['UBR'] } else { 0 }
    return [pscustomobject]@{ Build = $build; Version = "10.0.$build.$update"; Name = $name }
}

function Get-SchannelFact {
    # What Schannel uses for an application that sets nothing of its own.
    param([Collections.IDictionary]$Names, $Windows)
    $say = @{ Names = $Names; Version = $Windows.Version }
    foreach ($role in 'Server', 'Client') {
        $settings = @{}
        foreach ($name in (Get-KeyName -Table (Get-VersionDefault -Build $Windows.Build))) {
            foreach ($setting in 'Enabled', 'DisabledByDefault') { $settings["$name $setting"] = Read-MachineValue -Path "$SchannelKey\Protocols\$name\$role" -Name $setting }
        }
        $target = Get-SchannelTarget @say -Path $SchannelKey -Role $role.ToLowerInvariant()
        Get-VersionFact -Target $target -Build $Windows.Build -Settings $settings
    }
    $suites = Split-NameList -Value (Read-MachineValue -Path $ProviderKey -Name 'Functions').Value
    # Later builds gain groups in updates, so no group there is out of the version's reach.
    $groups = if ($Windows.Build -lt 26100) { $ClassicGroups } else { $null }
    Get-ListFact @say -Check 'tls.ciphers' -Table $SuiteTable -Name 'Functions' -Available $suites
    Get-ListFact @say -Check 'tls.groups' -Table $SuiteTable -Name 'EccCurves' -Available $groups
    Get-ListFact @say -Check 'tls.signatures' -Table $SignatureTable -Name 'Functions'
}

# The job

function Get-Distrust {
    # The first place on the way to a path that can't be trusted and why, or nothing. Each folder has to be a real one that administrators alone can change.
    param([string]$Path, [int]$FolderMask = $FileWriteMask)
    if (-not (Test-FullPath -Value $Path)) { return @{ path = $Path; why = 'unread' } }
    if ((New-Object IO.DriveInfo($Path.Substring(0, 1))).DriveType -ne [IO.DriveType]::Fixed) { return @{ path = $Path; why = 'unread' } }
    $folder = New-Object IO.DirectoryInfo((Split-Path -Path $Path -Parent))
    $mask = $FolderMask
    while ($null -ne $folder) {
        try {
            if ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint) { return @{ path = $folder.FullName; why = 'link' } }
            $sddl = $folder.GetAccessControl($AclSections).GetSecurityDescriptorSddlForm($AclSections)
        }
        catch { return @{ path = $folder.FullName; why = 'unread' } }
        if (@(Get-UntrustedSid -Sddl $sddl -Mask $mask -Trusted $AdminSids).Count) { return @{ path = $folder.FullName; why = 'writable' } }
        $folder = $folder.Parent
        $mask = $FolderAboveMask
    }
}

function Read-TrustedFile {
    # A file's text and hash. What was opened is what is checked, so a swap in between gains nothing.
    param([string]$Path)
    $result = [pscustomobject]@{ Text = ''; Hash = ''; Distrust = Get-Distrust -Path $Path }
    if ($result.Distrust) { return $result }
    $stream = $null
    $why = ''
    try {
        if ([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint) { $why = 'link' }
        else {
            $stream = New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
            $sddl = $stream.GetAccessControl().GetSecurityDescriptorSddlForm($AclSections)
            if (@(Get-UntrustedSid -Sddl $sddl -Mask $FileWriteMask -Trusted $AdminSids).Count) { $why = 'writable' }
            elseif ($stream.Length -gt $MaxFileBytes) { $why = 'unread' }
            else {
                $sha = [Security.Cryptography.SHA256]::Create()
                try { $result.Hash = ([BitConverter]::ToString($sha.ComputeHash($stream)) -replace '-', '').ToLowerInvariant() }
                finally { $sha.Dispose() }
                $stream.Position = 0
                $result.Text = (New-Object IO.StreamReader($stream, (New-Object Text.UTF8Encoding($false, $true)))).ReadToEnd()
            }
        }
    }
    catch { $why = 'unread' }
    finally { if ($null -ne $stream) { $stream.Dispose() } }
    if ($why) { $result.Distrust = @{ path = $Path; why = $why } }
    return $result
}

function Get-TaskDistrust {
    # Why the booked task can't be trusted, or nothing. Windows lets any account add a task to a folder, so the folders are held to less.
    $distrust = Get-Distrust -Path $TaskFile -FolderMask $FolderAboveMask
    if ($distrust) { return $distrust }
    try { $sddl = [IO.File]::GetAccessControl($TaskFile, $AclSections).GetSecurityDescriptorSddlForm($AclSections) }
    catch { return @{ path = $TaskFile; why = 'unread' } }
    if (@(Get-UntrustedSid -Sddl $sddl -Mask $FileWriteMask -Trusted $AdminSids).Count) { return @{ path = $TaskFile; why = 'writable' } }
}

function Get-RunTime {
    # The time of this run, in a later second than the last. Two records of one check with the same time can't be put in order.
    param($Before)
    $last = if ($Before -is [Collections.IDictionary]) { Get-Field -Table $Before -Name 'at' }
    $now = [datetime]::UtcNow
    while ((Format-Time -Time $now) -ceq $last) {
        Start-Sleep -Milliseconds 50
        $now = [datetime]::UtcNow
    }
    return $now
}

function Get-Boot {
    # When this host started, which stays the same text until it starts again. A restart is an uptime the time since the last run doesn't explain, as a start worked out from the clock drifts by minutes over months.
    param($Before, [datetime]$Now, [long]$Up)
    $known = (Test-KeySet -Value $Before -Required 'id', 'up', 'at' -Allowed 'id', 'up', 'at') -and (Test-Text -Value $Before['id'] -Pattern $TimePattern) -and (Test-WholeNumber -Value $Before['up']) -and (Test-Text -Value $Before['at'] -Pattern $TimePattern)
    $same = $false
    if ($known) {
        try { $same = [Math]::Abs(($Now - (ConvertTo-UtcTime -Text $Before['at'])).TotalSeconds + $Before['up'] - $Up) -le $BootSlack }
        catch { Write-Debug "Its time is no date: $_" }
    }
    $id = if ($same) { $Before['id'] } else { Format-Time -Time $Now.AddSeconds(-$Up) }
    return [ordered]@{ id = $id; up = $Up; at = Format-Time -Time $Now }
}

function Read-JobState {
    # What the last run left under one name. Anything an account but the check's could write, or that can't be read, counts as none.
    param([string]$Name)
    try { $account = ([Security.Principal.NTAccount]$JobAccount).Translate([Security.Principal.SecurityIdentifier]).Value }
    catch { return $null }
    $read = Read-MachineValue -Path $StateKey -Name $Name -AlsoTrusted $account
    if (-not $read.Set -or $read.Value -isnot [string]) { return $null }
    try { return ConvertFrom-JsonText -Text $read.Value }
    catch { return $null }
}

function Save-JobState {
    param([string]$Name, $Value)
    $hive = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    $key = $hive.OpenSubKey($StateKey, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [Security.AccessControl.RegistryRights]'QueryValues, SetValue')
    if ($null -eq $key) { throw "HKLM\$StateKey is not there. Install-HyperiTlsCheck.ps1 makes it." }
    try { $key.SetValue($Name, (ConvertTo-JsonText -Value $Value), [Microsoft.Win32.RegistryValueKind]::String) }
    finally { $key.Dispose(); $hive.Dispose() }
}

function Get-Device {
    param($Windows)
    $uid = (Read-MachineValue -Path 'SOFTWARE\Microsoft\Cryptography' -Name 'MachineGuid').Value
    return [ordered]@{
        hostname = ConvertTo-CleanText -Value ([Net.Dns]::GetHostName()) -Limit 253
        uid      = ConvertTo-CleanText -Value $(if ($uid) { $uid } else { 'unknown' }) -Limit 64
        os       = [ordered]@{ name = ConvertTo-CleanText -Value $Windows.Name; type = 'windows' }
    }
}

function Format-ProductRecord {
    # What sends this host's logs, at start and once a day.
    param([Collections.IDictionary]$Device, [string]$Version, [string]$Time, [bool]$Start)
    $product = [ordered]@{ name = $ProductName; vendor_name = 'HyperI'; version = $Version; url_string = $ProductUrl }
    $activity = if ($Start) { 3 } else { 99 }
    $record = [ordered]@{ activity_id = $activity }
    if (-not $Start) { $record['activity_name'] = 'Running' }
    $record['category_uid'] = 6
    $record['class_name'] = 'Application Lifecycle'
    $record['class_uid'] = 6002
    $record['type_uid'] = 600200 + $activity
    $record['time'] = $Time
    $record['severity_id'] = 1
    $record['message'] = "$ProductName $Version by HyperI $(if ($Start) { 'started' } else { 'is running' }), $ProductUrl"
    $record['metadata'] = [ordered]@{ version = '1.10.0'; product = $product }
    $record['app'] = $product
    $record['device'] = $Device
    return $record
}

function Get-ProductRecord {
    # The product record when one is due, and what to keep once it is sent.
    param([Collections.IDictionary]$Device, [string]$Version, [datetime]$Now, [string]$Boot, $Before)
    $time = Format-Time -Time $Now
    $known = (Test-KeySet -Value $Before -Required 'boot', 'sent', 'version' -Allowed 'boot', 'sent', 'version') -and (Test-Text -Value $Before['sent'] -Pattern $TimePattern)
    $start = -not $known -or $Before['boot'] -cne $Boot -or $Before['version'] -cne $Version
    if (-not $start) {
        # A time that is no date counts as none sent.
        try { $age = ($Now - (ConvertTo-UtcTime -Text $Before['sent'])).TotalHours } catch { $age = -1 }
        if ($age -ge 0 -and $age -lt 24) { return $null }
    }
    return [pscustomobject]@{
        Record = Format-ProductRecord -Device $Device -Version $Version -Time $time -Start $start
        State  = [ordered]@{ boot = $Boot; sent = $time; version = $Version }
    }
}

function Write-Record {
    # One event a record, with the record as its only text.
    param([object[]]$Records)
    $log = New-Object Diagnostics.EventLog($LogName, '.', $LogName)
    try {
        foreach ($record in $Records) { $log.WriteEntry((ConvertTo-JsonText -Value $record), [Diagnostics.EventLogEntryType]::Information, $record['class_uid']) }
    }
    finally { $log.Dispose() }
}

function Invoke-TlsCheck {
    # One run: what to send, and the state to keep once it is sent.
    param([string]$ScriptPath, [string]$ProfileName, [int]$IntervalSeconds, [switch]$Booked)
    $windows = Get-WindowsVersion
    # -Show compares with no last run, so it gives every result.
    $before = if ($Booked) { Read-JobState -Name 'tls' }
    $productBefore = if ($Booked) { Read-JobState -Name 'product' }
    $bootBefore = if ($Booked) { Read-JobState -Name 'boot' }
    $now = Get-RunTime -Before $bootBefore
    $boot = Get-Boot -Before $bootBefore -Now $now -Up ([long]([Diagnostics.Stopwatch]::GetTimestamp() / [Diagnostics.Stopwatch]::Frequency))
    $device = Get-Device -Windows $windows
    $scan = [ordered]@{
        set           = 'tls'
        now           = Format-Time -Time $now
        boot          = $boot['id']
        interval_secs = $IntervalSeconds
        scan_uid      = [guid]::NewGuid().ToString()
        checker_hash  = ''
        product       = [ordered]@{ name = $ProductName; version = $ProductVersion }
        device        = $device
        profile       = $ProfileName
        facts         = @()
        state         = $before
    }
    try {
        $folder = Split-Path -Path $ScriptPath -Parent
        $program = Read-TrustedFile -Path $ScriptPath
        $lists = Read-TrustedFile -Path (Join-Path -Path $folder -ChildPath 'compliance.json')
        $ownPath = Join-Path -Path $folder -ChildPath 'profile.json'
        $own = if ([IO.File]::Exists($ownPath)) { Read-TrustedFile -Path $ownPath }
        $distrust = $program.Distrust
        if (-not $distrust) { $distrust = $lists.Distrust }
        if (-not $distrust -and $own) { $distrust = $own.Distrust }
        if (-not $distrust -and $lists.Hash -cne $ListsHash) { $distrust = @{ path = "$folder\compliance.json"; why = 'mismatch' } }
        if (-not $distrust -and $Booked) { $distrust = Get-TaskDistrust }
        if ($distrust) {
            $scan['untrusted'] = $distrust
            return [pscustomobject]@{ Records = (Invoke-Judge -Scan $scan -Shared @{}).Records; State = @{}; Failed = $true }
        }
        $scan['checker_hash'] = $program.Hash
        $shared = ConvertFrom-JsonText -Text $lists.Text
        $problem = ''
        if ($own) {
            # A mistake is named, never the text it is in.
            $document = try { ConvertFrom-JsonText -Text $own.Text } catch { $null }
            if ($document -is [Collections.IDictionary]) { $scan['profile'] = $document }
            else {
                $scan['profile'] = 'profile.json'
                $problem = "$ownPath is not a JSON object"
            }
        }
        $scan['facts'] = @(Get-SchannelFact -Names $shared['checks']['targets'] -Windows $windows)
        $given = Invoke-Judge -Scan $scan -Shared $shared -Problem $problem
        $state = @{ boot = $boot }
        if ($null -ne $given.State) { $state['tls'] = $given.State }
        $records = @($given.Records)
        $product = Get-ProductRecord -Device $device -Version $ProductVersion -Now $now -Boot $boot['id'] -Before $productBefore
        if ($null -ne $product) {
            $records = @($product.Record) + $records
            $state['product'] = $product.State
        }
        return [pscustomobject]@{ Records = $records; State = $state; Failed = $records[-1]['compliance']['status_code'] -ceq 'profile_error' }
    }
    catch {
        # Its text could hold a value it read, so it goes to the console and never in a record.
        Write-Warning "Line $($_.InvocationInfo.ScriptLineNumber): $($_.Exception.Message)"
        return [pscustomobject]@{ Records = @(Format-Refusal -Scan $scan -Code 'error' -Why "the check stopped on an error ($($_.Exception.GetType().Name))"); State = @{}; Failed = $true }
    }
}

# Where hyperi-agent runs, it reports this host.
$agent = Read-MachineValue -Path $AgentKey -Name 'Start'
if ($agent.Set -and $agent.Value -ne $ServiceDisabled -and -not $Show) { exit 0 }

$run = Invoke-TlsCheck -ScriptPath $PSCommandPath -ProfileName $TlsCheckProfile -IntervalSeconds $IntervalSeconds -Booked:(-not $Show)
if ($Show) {
    foreach ($record in $run.Records) { ConvertTo-JsonText -Value $record }
}
else {
    Write-Record -Records $run.Records
    foreach ($name in $run.State.get_Keys()) { Save-JobState -Name $name -Value $run.State[$name] }
}
if ($run.Failed) { exit 1 }
