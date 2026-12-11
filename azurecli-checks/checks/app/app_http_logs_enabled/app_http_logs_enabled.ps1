# app_http_logs_enabled
# Web apps (kind app*, not functionapp): PASS when a diagnostic setting has the
# AppServiceHTTPLogs category or the allLogs category group enabled.
# Diagnostic settings are read per app via ARM.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$apps = @(Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.Web/sites?api-version=2023-12-01" `
    "value[?starts_with(kind || 'app', 'app') && !contains(kind || '', 'functionapp')].{id: id, name: name, location: location}")

# One row per diagnostic setting: name, and the first matching enabled log
# entry ('AppServiceHTTPLogs' category, 'allLogs' group, or 'None').
$settingsQuery = @'
value[].{name: name, match: (properties.logs[?enabled == `true` && (category == 'AppServiceHTTPLogs' || categoryGroup == 'allLogs')] | [0].category) || ((properties.logs[?enabled == `true` && (category == 'AppServiceHTTPLogs' || categoryGroup == 'allLogs')] | [0].categoryGroup) || 'None')}
'@

foreach ($a in $apps) {
    if (-not $a.id) { continue }
    if (-not (Rg-Selected $a.id)) { continue }
    $name = $a.name
    try {
        $settings = @(Arm-Rows "$($a.id)/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview" $settingsQuery)
    } catch {
        Emit MANUAL $a.id $name $a.location "Could not read the diagnostic settings of app $name."
        continue
    }
    $status = 'FAIL'
    $msg = "App $name does not have a diagnostic setting."
    # if/elseif instead of switch: `break` inside a switch would not leave the foreach.
    foreach ($s in $settings) {
        $dsName = "$($s.name)"
        if (-not $dsName) { continue }
        $match = "$($s.match)"
        if ($match -ceq 'AppServiceHTTPLogs') {
            $status = 'PASS'
            $msg = "App $name has HTTP Logs enabled in diagnostic setting $dsName."
            break
        } elseif ($match -ceq 'allLogs') {
            $status = 'PASS'
            $msg = "App $name has allLogs category group which includes HTTP Logs enabled in diagnostic setting $dsName."
            break
        } else {
            $msg = "App $name does not have HTTP Logs enabled in diagnostic setting $dsName."
        }
    }
    Emit $status $a.id $name $a.location $msg
}
