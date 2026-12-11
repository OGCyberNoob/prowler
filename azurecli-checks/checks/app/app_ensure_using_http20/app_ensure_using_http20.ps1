# app_ensure_using_http20
# Web apps (kind app*): PASS when siteConfig http20Enabled is true.
# az webapp list does not return siteConfig, so config/web is read per app (ARM).
. (Join-Path $env:AZCC_LIB 'common.ps1')

$apps = @(Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.Web/sites?api-version=2023-12-01" `
    "value[?starts_with(kind || 'app', 'app')].{id: id, name: name, location: location}")

$stQuery = @'
(properties.http20Enabled == `true` && 'PASS') || 'FAIL'
'@

foreach ($a in $apps) {
    if (-not $a.id) { continue }
    if (-not (Rg-Selected $a.id)) { continue }
    try {
        $st = "$(Rest-Json "$ARM_URL$($a.id)/config/web?api-version=2023-12-01" $stQuery)"
    } catch {
        $st = ''
    }
    if ($st -ceq 'PASS') {
        Emit PASS $a.id $a.name $a.location "HTTP/2.0 is enabled for app '$($a.name)'."
    } elseif ($st -ceq 'FAIL') {
        Emit FAIL $a.id $a.name $a.location "HTTP/2.0 is not enabled for app '$($a.name)'."
    } else {
        Emit MANUAL $a.id $a.name $a.location "Could not read the configuration of app '$($a.name)'."
    }
}
