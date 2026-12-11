# vm_backup_enabled
# PASS when the VM appears as a protected item (workloadType "VM") in any
# Recovery Services vault of the subscription. Like Prowler, a protected item
# is matched to a VM by name: the last ";"-separated segment of the item name
# (e.g. "VM;iaasvmcontainerv2;rg;vmname"), case-insensitive.
# Vaults and protected items are read through ARM (no az extension needed).
# All vaults are considered, even outside --resource-groups, so a VM backed up
# to a vault in another resource group is not reported as unprotected.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$vms = @(Az-Json vm list --subscription $SUBSCRIPTION_ID --query "[].{id: id, name: name, location: location}")
if ($vms.Count -eq 0) { return }

# vm name (lower case) -> vault name (first match wins); hashtable keys are case-insensitive.
$protectedBy = @{}
$vaults = @(Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.RecoveryServices/vaults?api-version=2023-04-01" `
        'value[].{id: id, name: name}')
foreach ($v in $vaults) {
    if (-not $v.id) { continue }
    $items = @(Arm-Rows "$($v.id)/backupProtectedItems?api-version=2023-04-01" `
            "value[?properties.workloadType == 'VM'].name")
    foreach ($item in $items) {
        if (-not "$item") { continue }
        $key = "$item".Split(';')[-1].ToLowerInvariant()
        if (-not $protectedBy.ContainsKey($key) -or -not $protectedBy[$key]) { $protectedBy[$key] = $v.name }
    }
}

foreach ($vm in $vms) {
    if (-not $vm.id) { continue }
    $vault = "$($protectedBy["$($vm.name)".ToLowerInvariant()])"
    if ($vault) {
        Emit PASS $vm.id $vm.name $vm.location "VM $($vm.name) is protected by Azure Backup (vault: $vault)."
    } else {
        Emit FAIL $vm.id $vm.name $vm.location "VM $($vm.name) is not protected by Azure Backup."
    }
}
