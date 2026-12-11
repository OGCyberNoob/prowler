# app_function_access_keys_configured
# Function apps (kind functionapp*): PASS when the function app has at least
# one function key (host keys "functionKeys"). Uses `az functionapp keys list`
# (read-only listkeys action; only the number of keys is read, never values).
# Functions whose keys cannot be listed are skipped, as in Prowler.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$functions = @(Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.Web/sites?api-version=2023-12-01" `
    "value[?starts_with(kind || '', 'functionapp')].{id: id, name: name, location: location}")

foreach ($f in $functions) {
    if (-not $f.id) { continue }
    if (-not (Rg-Selected $f.id)) { continue }
    $rg = Rg-FromId $f.id
    $r = Az-Try functionapp keys list --subscription $SUBSCRIPTION_ID -g $rg -n $f.name `
        --query "(functionKeys == null && 'None') || to_string(length(functionKeys))"
    if (-not $r.Ok -or $r.Data.Count -eq 0) { continue }
    $count = "$($r.Data[0])"
    if ($count -notmatch '^[0-9]+$') { continue }
    if ([long]$count -gt 0) {
        Emit PASS $f.id $f.name $f.location "Function $($f.name) has function keys configured."
    } else {
        Emit FAIL $f.id $f.name $f.location "Function $($f.name) does not have function keys configured."
    }
}
