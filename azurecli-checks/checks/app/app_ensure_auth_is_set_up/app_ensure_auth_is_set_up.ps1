# app_ensure_auth_is_set_up
# Web apps (kind app*): PASS when App Service Authentication (authsettingsV2
# platform.enabled) is on. Read per app via ARM (az webapp auth needs an extension).
. (Join-Path $env:AZCC_LIB 'common.ps1')

$apps = @(Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.Web/sites?api-version=2023-12-01" `
    "value[?starts_with(kind || 'app', 'app')].{id: id, name: name, location: location}")

$stQuery = @'
(properties.platform.enabled == `true` && 'PASS') || 'FAIL'
'@

foreach ($a in $apps) {
    if (-not $a.id) { continue }
    if (-not (Rg-Selected $a.id)) { continue }
    try {
        $st = "$(Rest-Json "$ARM_URL$($a.id)/config/authsettingsV2?api-version=2023-12-01" $stQuery)"
    } catch {
        $st = ''
    }
    if ($st -ceq 'PASS') {
        Emit PASS $a.id $a.name $a.location "Authentication is set up for app '$($a.name)'."
    } elseif ($st -ceq 'FAIL') {
        Emit FAIL $a.id $a.name $a.location "Authentication is not set up for app '$($a.name)'."
    } else {
        Emit MANUAL $a.id $a.name $a.location "Could not read the authentication settings of app '$($a.name)'."
    }
}
