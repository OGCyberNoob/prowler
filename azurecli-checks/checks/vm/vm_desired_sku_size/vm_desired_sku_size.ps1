# vm_desired_sku_size
# PASS when the VM size (hardwareProfile.vmSize) is in desired_vm_sku_sizes.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$rows = @(Az-Json vm list --subscription $SUBSCRIPTION_ID `
    --query "[].{id: id, name: name, location: location, size: hardwareProfile.vmSize || ''}")

foreach ($r in $rows) {
    if (-not $r.id) { continue }
    $size = "$($r.size)"
    if ($size -and (Cfg-Contains 'desired_vm_sku_sizes' $size)) {
        Emit PASS $r.id $r.name $r.location "VM $($r.name) is using desired SKU size $size."
    } else {
        $shown = if ($size) { $size } else { 'an unknown size' }
        Emit FAIL $r.id $r.name $r.location "VM $($r.name) is using $shown which is not a desired SKU size."
    }
}
