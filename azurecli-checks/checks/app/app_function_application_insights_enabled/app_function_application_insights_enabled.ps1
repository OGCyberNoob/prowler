# app_function_application_insights_enabled
# Function apps (kind functionapp*): PASS when the app settings contain a
# non-empty APPINSIGHTS_INSTRUMENTATIONKEY or APPLICATIONINSIGHTS_CONNECTION_STRING.
# Only the count of matching settings is returned, never their values.
# Functions whose app settings cannot be read are skipped, as in Prowler.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$functions = @(Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.Web/sites?api-version=2023-12-01" `
    "value[?starts_with(kind || '', 'functionapp')].{id: id, name: name, location: location}")

foreach ($f in $functions) {
    if (-not $f.id) { continue }
    if (-not (Rg-Selected $f.id)) { continue }
    $rg = Rg-FromId $f.id
    $r = Az-Try functionapp config appsettings list --subscription $SUBSCRIPTION_ID -g $rg -n $f.name `
        --query "length([?(name == 'APPINSIGHTS_INSTRUMENTATIONKEY' || name == 'APPLICATIONINSIGHTS_CONNECTION_STRING') && value])"
    if (-not $r.Ok -or $r.Data.Count -eq 0) { continue }
    $count = "$($r.Data[0])"
    if ($count -notmatch '^[0-9]+$') { continue }
    if ([long]$count -gt 0) {
        Emit PASS $f.id $f.name $f.location "Function $($f.name) is using Application Insights."
    } else {
        Emit FAIL $f.id $f.name $f.location "Function $($f.name) is not using Application Insights."
    }
}
