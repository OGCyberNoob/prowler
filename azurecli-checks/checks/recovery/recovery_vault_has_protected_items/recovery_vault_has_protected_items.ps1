# recovery_vault_has_protected_items
# PASS when the Recovery Services vault has at least one backup protected item.
# Vaults come from `az backup vault list` (core); protected items from ARM
# (one call per vault, all pages). A vault whose items cannot be read is
# reported on stderr and makes the check fail (ERROR) after the other
# vaults are evaluated, instead of a misleading FAIL.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$API = 'api-version=2024-04-01'

$vaults = @(Az-Json backup vault list --subscription $SUBSCRIPTION_ID `
    --query '[].{id: id, name: name, location: location}')

$failed = 0
foreach ($v in $vaults) {
    if (-not $v.id) { continue }
    if (-not (Rg-Selected $v.id)) { continue }
    try {
        $items = @(Arm-Rows "$($v.id)/backupProtectedItems?$API" 'value[].id')
    } catch {
        [Console]::Error.WriteLine("ERROR: could not read backup protected items of vault $($v.name)")
        $failed = 1
        continue
    }
    $count = @($items | Where-Object { "$_" -ne '' }).Count
    if ($count -gt 0) {
        Emit PASS $v.id $v.name $v.location "Recovery Services vault '$($v.name)' has $count protected items."
    } else {
        Emit FAIL $v.id $v.name $v.location "Recovery Services vault '$($v.name)' has no protected items configured."
    }
}
# A bare `exit 1` would be lost by lib/run.ps1 (it runs the script with & and
# then exits 0), so throw to mark the check as ERROR.
if ($failed) { throw 'could not read backup protected items of one or more vaults' }
