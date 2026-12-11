# vm_jit_access_enabled
# PASS when the VM is listed in any Defender for Cloud JIT network access
# policy of the subscription (ids compared case-insensitively).
. (Join-Path $env:AZCC_LIB 'common.ps1')

$vms = @(Az-Json vm list --subscription $SUBSCRIPTION_ID --query "[].{id: id, name: name, location: location}")
if ($vms.Count -eq 0) { return }

# hashtable keys are case-insensitive.
$jit = @{}
$jitIds = @(Az-Json security jit-policy list --subscription $SUBSCRIPTION_ID `
    --query "[].virtualMachines[].id")
foreach ($vid in $jitIds) {
    if ("$vid") { $jit["$vid".ToLowerInvariant()] = 1 }
}

foreach ($vm in $vms) {
    if (-not $vm.id) { continue }
    if ($jit.ContainsKey("$($vm.id)".ToLowerInvariant())) {
        Emit PASS $vm.id $vm.name $vm.location "VM $($vm.name) has JIT (Just-in-Time) access enabled."
    } else {
        Emit FAIL $vm.id $vm.name $vm.location "VM $($vm.name) does not have JIT (Just-in-Time) access enabled."
    }
}
