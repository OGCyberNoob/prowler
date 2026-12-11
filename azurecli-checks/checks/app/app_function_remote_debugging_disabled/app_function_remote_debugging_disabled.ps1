# app_function_remote_debugging_disabled
# Function apps (kind functionapp*): PASS when siteConfig remoteDebuggingEnabled
# is false. Functions whose configuration (or the flag) is unavailable are
# skipped, as in Prowler.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$functions = @(Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.Web/sites?api-version=2023-12-01" `
    "value[?starts_with(kind || '', 'functionapp')].{id: id, name: name, location: location}")

foreach ($f in $functions) {
    if (-not $f.id) { continue }
    if (-not (Rg-Selected $f.id)) { continue }
    try {
        $rd = "$(Rest-Json "$ARM_URL$($f.id)/config/web?api-version=2023-12-01" 'properties.remoteDebuggingEnabled')"
    } catch {
        continue
    }
    # "$true" is 'True'; -eq is case-insensitive (matches True | true in the .sh).
    if ($rd -eq 'true') {
        Emit FAIL $f.id $f.name $f.location "Function $($f.name) has remote debugging enabled."
    } elseif ($rd -eq 'false') {
        Emit PASS $f.id $f.name $f.location "Function $($f.name) has remote debugging disabled."
    }
}
