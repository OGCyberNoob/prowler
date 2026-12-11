# app_ensure_python_version_is_latest
# Web apps (kind app*) running Python: PASS when the runtime version is at least
# the configured minimum (cfg python_latest_version, default 3.12). The version comes from
# siteConfig linuxFxVersion when it mentions python, else from siteConfig pythonVersion
# (Windows). Apps not running Python are skipped, as in Prowler.
. (Join-Path $env:AZCC_LIB 'common.ps1')

# Parse-RuntimeVersion VALUE -> first dotted number ("8.2" from "PHP|8.2"), '' if none
function Parse-RuntimeVersion([string]$Value) {
    if ($Value -match '[0-9]+(\.[0-9]+)*') { $Matches[0] } else { '' }
}

# Parse-JavaVersion VALUE -> Java major ('JAVA|17-java17'->17, 'TOMCAT|10.0-java11'->11, '1.8'->8)
function Parse-JavaVersion([string]$Value) {
    if ($Value -match '-(java|jre)([0-9]+)') { return [string][bigint]::Parse($Matches[2]) }
    $v = Parse-RuntimeVersion $Value
    if (-not $v) { return '' }
    $p = @($v.Split('.'))
    if ($p.Count -gt 1 -and [bigint]::Parse($p[0]) -eq 1) {
        [string][bigint]::Parse($p[1])
    } else {
        [string][bigint]::Parse($p[0])
    }
}

# Test-RuntimeVersionAtLeast CURRENT MINIMUM: compare only the common components
function Test-RuntimeVersionAtLeast([string]$Current, [string]$Minimum) {
    if (-not $Current -or -not $Minimum) { return $false }
    $c = @($Current.Split('.'))
    $m = @($Minimum.Split('.'))
    $n = [math]::Min($c.Count, $m.Count)
    for ($i = 0; $i -lt $n; $i++) {
        $ci = [bigint]::Parse($c[$i])
        $mi = [bigint]::Parse($m[$i])
        if ($ci -gt $mi) { return $true }
        if ($ci -lt $mi) { return $false }
    }
    $true
}

$LANG_KEY = 'python'
$LABEL = 'Python'
$FIELD = 'pythonVersion'
$MINIMUM = Cfg 'python_latest_version' '3.12'
if (-not $MINIMUM) { $MINIMUM = '3.12' }
$IS_JAVA = $false

$apps = @(Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.Web/sites?api-version=2023-12-01" `
    "value[?starts_with(kind || 'app', 'app')].{id: id, name: name, location: location}")

foreach ($a in $apps) {
    if (-not $a.id) { continue }
    if (-not (Rg-Selected $a.id)) { continue }
    $name = $a.name
    try {
        $row = Rest-Json "$ARM_URL$($a.id)/config/web?api-version=2023-12-01" `
            "{fx: properties.linuxFxVersion, win: properties.$FIELD}"
    } catch {
        Emit MANUAL $a.id $name $a.location "Could not read the configuration of app '$name'."
        continue
    }
    $linuxFx = "$($row.fx)"
    $windowsVersion = "$($row.win)"
    $isLang = $linuxFx.ToLowerInvariant().Contains($LANG_KEY)
    if (-not $isLang -and -not $windowsVersion) { continue }
    if ($isLang) {
        $framework = $linuxFx
    } elseif ($IS_JAVA) {
        $framework = "java$windowsVersion"
    } else {
        $framework = $windowsVersion
    }
    if ($IS_JAVA) {
        $current = Parse-JavaVersion $framework
        $wanted = Parse-JavaVersion $MINIMUM
        $shownMin = "java $MINIMUM"
    } else {
        $current = Parse-RuntimeVersion $framework
        $wanted = Parse-RuntimeVersion $MINIMUM
        $shownMin = $MINIMUM
    }
    if (Test-RuntimeVersionAtLeast $current $wanted) {
        Emit PASS $a.id $name $a.location "$LABEL version is set to '$framework', which meets the minimum supported version '$shownMin', for app '$name'."
    } else {
        Emit FAIL $a.id $name $a.location "$LABEL version is set to '$framework', which is below the minimum supported version '$shownMin', for app '$name'."
    }
}
