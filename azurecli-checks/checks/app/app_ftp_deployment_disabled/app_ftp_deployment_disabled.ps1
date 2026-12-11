# app_ftp_deployment_disabled
# Web apps (kind app*): PASS when siteConfig ftpsState is not AllAllowed
# (FtpsOnly or Disabled), same as Prowler.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$apps = @(Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.Web/sites?api-version=2023-12-01" `
    "value[?starts_with(kind || 'app', 'app')].{id: id, name: name, location: location}")

$stQuery = @'
(properties.ftpsState != 'AllAllowed' && 'PASS') || 'FAIL'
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
        Emit PASS $a.id $a.name $a.location "FTP is disabled for app '$($a.name)'."
    } elseif ($st -ceq 'FAIL') {
        Emit FAIL $a.id $a.name $a.location "FTP is enabled for app '$($a.name)'."
    } else {
        Emit MANUAL $a.id $a.name $a.location "Could not read the configuration of app '$($a.name)'."
    }
}
