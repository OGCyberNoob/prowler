# app_remote_debugging_disabled
# Web apps (kind app*): PASS when siteConfig remoteDebuggingEnabled is false.
# Apps whose configuration cannot be read are skipped (as in Prowler).
. (Join-Path $env:AZCC_LIB 'common.ps1')

$apps = @(Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.Web/sites?api-version=2023-12-01" `
    "value[?starts_with(kind || 'app', 'app')].{id: id, name: name, location: location}")

$stQuery = @'
(properties.remoteDebuggingEnabled == `true` && 'FAIL') || 'PASS'
'@

foreach ($a in $apps) {
    if (-not $a.id) { continue }
    if (-not (Rg-Selected $a.id)) { continue }
    try {
        $st = "$(Rest-Json "$ARM_URL$($a.id)/config/web?api-version=2023-12-01" $stQuery)"
    } catch {
        continue
    }
    if ($st -ceq 'PASS') {
        Emit PASS $a.id $a.name $a.location "Remote debugging is disabled for app '$($a.name)'."
    } elseif ($st -ceq 'FAIL') {
        Emit FAIL $a.id $a.name $a.location "Remote debugging is enabled for app '$($a.name)'."
    }
}
