# vm_scaleset_not_empty
# FAIL when the scale set has no VM instances (az vmss list-instances, one
# call per scale set, same API Prowler uses).
. (Join-Path $env:AZCC_LIB 'common.ps1')

$rows = @(Az-Json vmss list --subscription $SUBSCRIPTION_ID --query "[].{id: id, name: name, location: location}")

foreach ($r in $rows) {
    if (-not $r.id) { continue }
    if (-not (Rg-Selected $r.id)) { continue }
    $raw = @(Az-Json vmss list-instances --subscription $SUBSCRIPTION_ID `
            --resource-group (Rg-FromId $r.id) --name $r.name --query 'length(@)')
    $count = 0
    if ($raw.Count -gt 0 -and "$($raw[0])" -match '^\d+$') { $count = [long]"$($raw[0])" }
    if ($count -gt 0) {
        Emit PASS $r.id $r.name $r.location "Scale set '$($r.name)' has $count VM instances."
    } else {
        Emit FAIL $r.id $r.name $r.location "Scale set '$($r.name)' is empty: no VM instances present."
    }
}
