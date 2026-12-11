# app_function_ftps_deployment_disabled
# Function apps (kind functionapp*): PASS only when siteConfig ftpsState is
# Disabled. If the configuration cannot be read the state is unknown and the
# finding is FAIL ("FTP or FTPS"), as in Prowler.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$functions = @(Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.Web/sites?api-version=2023-12-01" `
    "value[?starts_with(kind || '', 'functionapp')].{id: id, name: name, location: location}")

foreach ($f in $functions) {
    if (-not $f.id) { continue }
    if (-not (Rg-Selected $f.id)) { continue }
    try {
        $ftps = "$(Rest-Json "$ARM_URL$($f.id)/config/web?api-version=2023-12-01" 'properties.ftpsState')"
    } catch {
        $ftps = ''
    }
    if ($ftps -ceq 'Disabled') {
        Emit PASS $f.id $f.name $f.location "Function $($f.name) has FTP and FTPS deployment disabled."
    } elseif ($ftps -ceq 'AllAllowed') {
        Emit FAIL $f.id $f.name $f.location "Function $($f.name) has FTP deployment enabled."
    } elseif ($ftps -ceq 'FtpsOnly') {
        Emit FAIL $f.id $f.name $f.location "Function $($f.name) has FTPS deployment enabled."
    } else {
        Emit FAIL $f.id $f.name $f.location "Function $($f.name) has FTP or FTPS deployment enabled."
    }
}
