# Shared helpers for azcli-checks PowerShell check scripts (PowerShell 7.3+).
#
# Every PowerShell check script dot-sources this file:
#     . (Join-Path $env:AZCC_LIB 'common.ps1')
# and is started by the runner through lib/run.ps1, which turns an uncaught
# error into "ERROR: <message>" on stderr and exit code 1.
#
# Environment provided by the runner (also exposed as PowerShell variables):
#   $SUBSCRIPTION_ID    subscription being assessed (empty for tenant-scoped checks)
#   $SUBSCRIPTION_NAME  display name of that subscription
#   $TENANT_ID          tenant id
#   $CHECK_ID           id of the running check
#   $AZCC_CLOUD         AzureCloud | AzureUSGovernment (| AzureChinaCloud)
#   $ARM_URL            ARM endpoint of that cloud, no trailing slash
#   $GRAPH_URL          Microsoft Graph endpoint, no trailing slash
#   $env:AZCC_RESOURCE_GROUPS   comma-separated resource-group filter (empty = all)
#   $env:AZCC_CFG_<KEY>         configuration values (read them with Cfg / Cfg-List)
#   NEVER hard-code management.azure.com / graph.microsoft.com in a check:
#   use $ARM_URL / $GRAPH_URL so checks work in Azure Government.
#
# Output contract (same as the bash checks): findings are reported ONLY through
# Emit / Emit-Rows. Each finding is one line on stdout:
#     AZCC<TAB>STATUS<TAB>RESOURCE_ID<TAB>RESOURCE_NAME<TAB>LOCATION<TAB>STATUS_EXTENDED
# STATUS is PASS, FAIL or MANUAL. Other stdout is ignored; diagnostics go to
# stderr (Write-Warning / [Console]::Error). A terminating error marks the check
# as ERROR (findings already emitted are kept).
#
# Writing queries: az output is requested as JSON (-o json) and parsed, so
# null is $null and booleans are $true/$false (no tsv "None"/"True" strings).
# Put JMESPath queries in single-quoted here-strings so neither ' nor ` needs
# escaping, and insert values with .Replace():
#     $q = @'
#     [?name=='{{NAME}}'].[(enabled == `true` && 'PASS') || 'FAIL', id, name, location, 'msg']
#     '@.Replace('{{NAME}}', $name)
# Always wrap a call whose result you store in @(...): PowerShell unrolls a
# one-element array, so  $rows = @(Az-Json ...)  keeps a list a list.

#Requires -Version 7.3
Set-StrictMode -Version 1
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$PSNativeCommandArgumentPassing = 'Standard'
$PSNativeCommandUseErrorActionPreference = $false

$utf8 = [System.Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = $utf8
$OutputEncoding = $utf8

$SUBSCRIPTION_ID   = "$env:SUBSCRIPTION_ID"
$SUBSCRIPTION_NAME = "$env:SUBSCRIPTION_NAME"
$TENANT_ID         = "$env:TENANT_ID"
$CHECK_ID          = if ($env:CHECK_ID) { $env:CHECK_ID } else { 'unknown' }
$AZCC_CLOUD        = "$env:AZCC_CLOUD"
$ARM_URL           = if ($env:ARM_URL) { $env:ARM_URL.TrimEnd('/') } else { 'https://management.azure.com' }
$GRAPH_URL         = if ($env:GRAPH_URL) { $env:GRAPH_URL.TrimEnd('/') } else { 'https://graph.microsoft.com' }

$env:AZURE_CORE_ONLY_SHOW_ERRORS = '1'
$env:AZURE_CORE_NO_COLOR = '1'
$env:AZURE_CORE_COLLECT_TELEMETRY = '0'
# never let a check auto-install an az extension on the client machine
$env:AZURE_EXTENSION_USE_DYNAMIC_INSTALL = 'no'
$env:PYTHONIOENCODING = 'utf-8'

# --- locating the Azure CLI ----------------------------------------------------
# On Windows `az` is az.cmd, and cmd.exe mangles arguments that contain
# " & | < > ^ (JMESPath queries, Graph URLs with &$filter=...). So, when the
# MSI layout is found (...\CLI2\wbin\az.cmd next to ...\CLI2\python.exe), the
# CLI's Python is called directly, exactly as az.cmd does, and PowerShell's
# Standard argument passing quotes every argument correctly.
$script:AzccAzExe = $null
$script:AzccAzPrefix = @()
& {
    $cmd = Get-Command -Name az -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $cmd) { throw 'Azure CLI (az) was not found on PATH.' }
    $script:AzccAzExe = $cmd.Source
    if ($IsWindows -and $cmd.Source -match '\.(cmd|bat)$') {
        $py = Join-Path (Split-Path (Split-Path $cmd.Source -Parent) -Parent) 'python.exe'
        if (Test-Path -LiteralPath $py) {
            $script:AzccAzExe = $py
            $script:AzccAzPrefix = @('-IBm', 'azure.cli')
        }
    }
}

# Invoke-AzRaw ARGS...: run the real az once; returns @{Code; Out; Err}.
function Invoke-AzRaw {
    $errFile = [System.IO.Path]::GetTempFileName()
    try {
        $all = @($script:AzccAzPrefix) + @($args | ForEach-Object { [string]$_ })
        $out = & $script:AzccAzExe @all 2>$errFile
        $code = $LASTEXITCODE
        $err = [System.IO.File]::ReadAllText($errFile)
    } finally {
        Remove-Item -LiteralPath $errFile -Force -ErrorAction SilentlyContinue
    }
    [pscustomobject]@{ Code = $code; Out = (@($out) -join "`n"); Err = $err }
}

# az ARGS...: replaces the az command for every check that dot-sources this
# file, retrying transient failures (throttling, 5xx, timeouts) with exponential
# backoff. AZCC_RETRIES (default 3) sets the number of retries; 0 disables them.
# Returns @{Code; Out; Err} and sets $LASTEXITCODE.
$script:AzccTransient = 'Internal Server Error|TooManyRequests|Too Many Requests|\b429\b|\b50[0234]\b|Service Unavailable|Bad Gateway|Gateway Time-?out|timed out|Connection (reset|aborted)|RetryableError|ServerTimeout'
function Invoke-Az {
    $max = if ($env:AZCC_RETRIES -match '^\d+$') { [int]$env:AZCC_RETRIES } else { 3 }
    $attempt = 0
    while ($true) {
        $r = Invoke-AzRaw @args
        if ($r.Code -eq 0 -or $attempt -ge $max -or $r.Err -notmatch $script:AzccTransient) { break }
        $attempt++
        [Console]::Error.WriteLine("azcc: ${CHECK_ID}: transient az error, retry $attempt/$max")
        Start-Sleep -Seconds ([math]::Pow(2, $attempt))
    }
    $global:LASTEXITCODE = $r.Code
    $r
}
# az ARGS...: the az command with retries; stdout to the pipeline (as lines),
# stderr to stderr, exit code in $LASTEXITCODE. Prefer Az-Json in checks.
function az {
    $r = Invoke-Az @args
    if ($r.Err) { [Console]::Error.Write($r.Err) }
    if ($r.Out) { $r.Out -split "`n" }
}

function ConvertFrom-AzJson([string]$Text) {
    if ([string]::IsNullOrWhiteSpace($Text)) { return }
    try {
        $parsed = ConvertFrom-Json -InputObject $Text -NoEnumerate -Depth 200
    } catch {
        # Objects with keys that differ only by case (seen in some ARM payloads)
        # cannot become PSCustomObjects; a case-sensitive hashtable can.
        $parsed = ConvertFrom-Json -InputObject $Text -NoEnumerate -Depth 200 -AsHashtable
    }
    if ($parsed -is [array]) { foreach ($i in $parsed) { , $i } } else { $parsed }
}

function Get-AzError($r) {
    $lines = @(($r.Err -split "`r?`n") | Where-Object { $_.Trim() })
    $e = @($lines | Where-Object { $_ -match 'ERROR' })
    $msg = if ($e) { $e[-1] } elseif ($lines) { $lines[-1] } else { "az exited with code $($r.Code)" }
    $msg.Trim()
}

# Az-Json ARGS...: run az with JSON output and return the parsed result (an
# array is written element by element: wrap the call in @(...)). Throws (the
# check becomes ERROR) when az fails.
function Az-Json {
    $r = Invoke-Az @args --only-show-errors -o json
    if ($r.Code -ne 0) { throw "az $($args[0..1] -join ' ') failed: $(Get-AzError $r)" }
    ConvertFrom-AzJson $r.Out
}

# Az-JsonSoft ARGS...: like Az-Json but never throws; returns nothing on error.
# Use for per-resource lookups where one inaccessible resource should not abort
# the whole check (the caller decides the status).
function Az-JsonSoft {
    $r = Invoke-Az @args --only-show-errors -o json
    if ($r.Code -ne 0) { return }
    ConvertFrom-AzJson $r.Out
}

# Az-Try ARGS...: returns @{Ok; Data; Error}, for callers that need the reason
# a call failed (e.g. "not supported for the account"). Data is an array.
function Az-Try {
    $r = Invoke-Az @args --only-show-errors -o json
    if ($r.Code -ne 0) { return [pscustomobject]@{ Ok = $false; Data = @(); Error = (Get-AzError $r) } }
    [pscustomobject]@{ Ok = $true; Data = @(ConvertFrom-AzJson $r.Out); Error = '' }
}

# Sub-Args: the --subscription argument for the current subscription (splat it: @(Sub-Args)).
function Sub-Args {
    if ($SUBSCRIPTION_ID) { '--subscription', $SUBSCRIPTION_ID }
}

# Rest-Rows URL ROWS_QUERY [NEXT_KEY]
# GET a paged REST collection (ARM or Microsoft Graph) with `az rest` and write
# the rows produced by ROWS_QUERY (a JMESPath projection, e.g.
# "value[].[id, displayName]") following every next link. Throws on failure.
function Rest-Rows([string]$Url, [string]$RowsQuery, [string]$NextKey = '') {
    if (-not $NextKey) { $NextKey = if ($Url.StartsWith($GRAPH_URL)) { '@odata.nextLink' } else { 'nextLink' } }
    $query = "{azccNext: `"$NextKey`", azccRows: $RowsQuery}"
    while ($Url) {
        $page = Az-Json rest --method get --url $Url --query $query
        foreach ($row in @($page.azccRows)) { if ($null -ne $row) { , $row } }
        $Url = "$($page.azccNext)"
    }
}

# Rest-Json URL [QUERY]: single (non-paged) GET, parsed. Throws on failure.
function Rest-Json([string]$Url, [string]$Query = '') {
    if ($Query) { Az-Json rest --method get --url $Url --query $Query }
    else { Az-Json rest --method get --url $Url }
}

# Graph-Rows PATH ROWS_QUERY: Rest-Rows against Microsoft Graph, e.g.
#   Graph-Rows '/v1.0/users?$select=id,displayName' 'value[].[id, displayName]'
function Graph-Rows([string]$Path, [string]$RowsQuery) {
    Rest-Rows "$GRAPH_URL$Path" $RowsQuery '@odata.nextLink'
}

# Arm-Rows PATH ROWS_QUERY: Rest-Rows against ARM (PATH includes api-version).
function Arm-Rows([string]$Path, [string]$RowsQuery) {
    Rest-Rows "$ARM_URL$Path" $RowsQuery 'nextLink'
}

# --- findings ------------------------------------------------------------------

function ConvertTo-AzccField($v) {
    if ($null -eq $v) { return '' }
    if ($v -is [datetime]) { $v = $v.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
    $s = [string]$v
    $s = $s -replace "`t", ' ' -replace "`r", '' -replace "`n", ' '
    if ($s -eq 'None') { $s = '' }
    $s
}

# Emit STATUS RESOURCE_ID RESOURCE_NAME LOCATION MESSAGE
function Emit([string]$Status, $ResourceId, $ResourceName, $Location, $Message) {
    if ($Status -notin 'PASS', 'FAIL', 'MANUAL') {
        throw "${CHECK_ID}: invalid status '$Status' for '$ResourceName'"
    }
    $fields = @($Status) + @($ResourceId, $ResourceName, $Location, $Message | ForEach-Object { ConvertTo-AzccField $_ })
    [Console]::Out.WriteLine('AZCC' + "`t" + ($fields -join "`t"))
}

# Emit-Rows: pipeline input of rows [STATUS, ID, NAME, LOCATION, MESSAGE]
# (typically  Az-Json ... --query "[].[status, id, name, location, message]" | Emit-Rows).
function Emit-Rows {
    process {
        $row = @($_)
        if ($row.Count -eq 0 -or -not $row[0]) { return }
        while ($row.Count -lt 5) { $row += '' }
        Emit $row[0] $row[1] $row[2] $row[3] $row[4]
    }
}

# --- config --------------------------------------------------------------------

# Cfg KEY [DEFAULT]: configuration value as a string (lists are comma separated).
function Cfg([string]$Key, [string]$Default = '') {
    $v = [Environment]::GetEnvironmentVariable('AZCC_CFG_' + $Key.ToUpperInvariant())
    if ($v) { $v } else { $Default }
}

# Cfg-List KEY: configuration list as an array of trimmed strings.
function Cfg-List([string]$Key) {
    , @((Cfg $Key) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}

# Cfg-Contains KEY VALUE: true if VALUE is one of the items of KEY (case-insensitive).
function Cfg-Contains([string]$Key, [string]$Value) {
    (Cfg-List $Key) -contains $Value
}

# --- small evaluation helpers ----------------------------------------------------

# ConvertTo-AzccDate VALUE -> [datetimeoffset] or $null (ISO-8601, epoch seconds or DateTime).
function ConvertTo-AzccDate($Value) {
    if ($null -eq $Value -or "$Value" -eq '' -or "$Value" -eq 'None') { return $null }
    if ($Value -is [datetime]) {
        $d = if ($Value.Kind -eq 'Unspecified') { [datetime]::SpecifyKind($Value, 'Utc') } else { $Value }
        return [datetimeoffset]$d
    }
    if ($Value -is [datetimeoffset]) { return $Value }
    if ("$Value" -match '^\d+$') { return [datetimeoffset]::FromUnixTimeSeconds([long]"$Value") }
    $out = [datetimeoffset]::MinValue
    $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal
    if ([datetimeoffset]::TryParse("$Value", [cultureinfo]::InvariantCulture, $styles, [ref]$out)) { return $out }
    $null
}

# Days-Since DATE -> whole days elapsed ($null if unparsable)
function Days-Since($Value) {
    $d = ConvertTo-AzccDate $Value
    if ($null -eq $d) { return $null }
    [int][math]::Floor(([datetimeoffset]::UtcNow - $d).TotalDays)
}

# Days-Until DATE -> whole days remaining (negative when in the past; $null if unparsable)
function Days-Until($Value) {
    $d = ConvertTo-AzccDate $Value
    if ($null -eq $d) { return $null }
    [int][math]::Truncate(($d - [datetimeoffset]::UtcNow).TotalDays)
}

# Version-Ge A B: true if dotted version A >= B (non-numeric parts compare as 0).
function Version-Ge([string]$A, [string]$B) {
    $pa = @($A -split '[.\-+]'); $pb = @($B -split '[.\-+]')
    $n = [math]::Max($pa.Count, $pb.Count)
    for ($i = 0; $i -lt $n; $i++) {
        $x = 0L; $y = 0L
        if ($i -lt $pa.Count) { [void][long]::TryParse($pa[$i], [ref]$x) }
        if ($i -lt $pb.Count) { [void][long]::TryParse($pb[$i], [ref]$y) }
        if ($x -ne $y) { return $x -gt $y }
    }
    $true
}

# Is-True VALUE: true for $true or the string "true" (any case).
function Is-True($Value) {
    if ($Value -is [bool]) { return $Value }
    "$Value" -eq 'true'
}

# Rg-FromId RESOURCE_ID -> resource group name ('' if none)
function Rg-FromId([string]$Id) {
    if ($Id -match '/resourceGroups/([^/]+)') { $Matches[1] } else { '' }
}

# --- resource-group scoping ------------------------------------------------------
# AZCC_RESOURCE_GROUPS: comma-separated resource groups selected by the user
# (empty = all). The runner also filters findings by resource id, so honouring
# this in a script is an optimisation, not a requirement.

# Rg-Selected RESOURCE_GROUP_OR_ID: true if no RG filter is set, or it matches.
function Rg-Selected([string]$RgOrId) {
    if (-not $env:AZCC_RESOURCE_GROUPS) { return $true }
    $rg = if ($RgOrId.StartsWith('/')) { Rg-FromId $RgOrId } else { $RgOrId }
    @($env:AZCC_RESOURCE_GROUPS -split ',' | ForEach-Object { $_.Trim() }) -contains $rg
}

# Get-SelectedRgs: the selected resource groups of the subscription.
function Get-SelectedRgs {
    if ($env:AZCC_RESOURCE_GROUPS) {
        $env:AZCC_RESOURCE_GROUPS -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }
    } else {
        Az-Json group list --subscription $SUBSCRIPTION_ID --query '[].name'
    }
}
