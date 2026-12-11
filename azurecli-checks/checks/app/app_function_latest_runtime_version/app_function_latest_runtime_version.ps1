# app_function_latest_runtime_version
# Function apps (kind functionapp*): PASS when the FUNCTIONS_EXTENSION_VERSION
# app setting is "~4". Functions whose app settings cannot be read are skipped,
# as in Prowler.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$functions = @(Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.Web/sites?api-version=2023-12-01" `
    "value[?starts_with(kind || '', 'functionapp')].{id: id, name: name, location: location}")

foreach ($f in $functions) {
    if (-not $f.id) { continue }
    if (-not (Rg-Selected $f.id)) { continue }
    $rg = Rg-FromId $f.id
    # "__unset__" distinguishes a missing setting from a failed call.
    $r = Az-Try functionapp config appsettings list --subscription $SUBSCRIPTION_ID -g $rg -n $f.name `
        --query "[?name == 'FUNCTIONS_EXTENSION_VERSION'].value | [0] || '__unset__'"
    if (-not $r.Ok -or $r.Data.Count -eq 0) { continue }
    $runtime = "$($r.Data[0])"
    if (-not $runtime) { continue }
    if ($runtime -ceq '__unset__') { $runtime = '' }
    if ($runtime -ceq '~4') {
        Emit PASS $f.id $f.name $f.location "Function $($f.name) is using the latest runtime."
    } else {
        Emit FAIL $f.id $f.name $f.location "Function $($f.name) is not using the latest runtime. The current runtime is '$runtime' and should be '~4'."
    }
}
