# app_minimum_tls_version_12
# Web apps (kind app*): PASS when siteConfig minTlsVersion is 1.2 or 1.3
# (hard-coded in Prowler, not taken from config).
. (Join-Path $env:AZCC_LIB 'common.ps1')

$apps = @(Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.Web/sites?api-version=2023-12-01" `
    "value[?starts_with(kind || 'app', 'app')].{id: id, name: name, location: location}")

foreach ($a in $apps) {
    if (-not $a.id) { continue }
    if (-not (Rg-Selected $a.id)) { continue }
    $readOk = $true
    try {
        $tls = "$(Rest-Json "$ARM_URL$($a.id)/config/web?api-version=2023-12-01" "properties.minTlsVersion || 'None'")"
    } catch {
        $readOk = $false
        $tls = ''
    }
    if ($readOk -and ($tls -ceq '1.2' -or $tls -ceq '1.3')) {
        Emit PASS $a.id $a.name $a.location "Minimum TLS version is set to $tls for app '$($a.name)'."
    } elseif (-not $readOk -or $tls -eq '') {
        Emit MANUAL $a.id $a.name $a.location "Could not read the configuration of app '$($a.name)'."
    } else {
        Emit FAIL $a.id $a.name $a.location "Minimum TLS version is not set to 1.2 for app '$($a.name)'."
    }
}
