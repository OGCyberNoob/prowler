# vm_sufficient_daily_backup_retention_period
# For each VM protected by Azure Backup (protected item with workloadType "VM"
# in a Recovery Services vault, matched by VM name like Prowler), compare the
# daily retention count of its backup policy with
# vm_backup_min_daily_retention_days (default 7).
# VMs without backup, or whose policy has no daily retention, are not reported
# (same as Prowler). Policy retention: properties.retentionPolicy.dailySchedule
# .retentionDuration.count, or for AzureWorkload policies the "Full"
# subProtectionPolicy entry.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$minDays = Cfg 'vm_backup_min_daily_retention_days' '7'
if ($minDays -notmatch '^\d+$') { $minDays = '7' }
$minDaysN = [decimal]$minDays

$vms = @(Az-Json vm list --subscription $SUBSCRIPTION_ID --query "[].{id: id, name: name, location: location}")
if ($vms.Count -eq 0) { return }

# hashtable keys are case-insensitive.
$itemPolicy = @{}   # vm name (lower) -> policy id (first match wins, even when empty)
$retention = @{}    # policy id (lower) -> daily retention count (string)
$vaults = @(Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.RecoveryServices/vaults?api-version=2023-04-01" `
        'value[].id')
foreach ($vaultId in $vaults) {
    if (-not "$vaultId") { continue }
    $items = @(Arm-Rows "$vaultId/backupProtectedItems?api-version=2023-04-01" `
            "value[?properties.workloadType == 'VM'].{name: name, policyId: properties.policyId || ''}")
    if ($items.Count -eq 0) { continue }
    foreach ($item in $items) {
        if (-not $item.name) { continue }
        $key = "$($item.name)".Split(';')[-1].ToLowerInvariant()
        if (-not $itemPolicy.ContainsKey($key)) { $itemPolicy[$key] = "$($item.policyId)" }
    }
    $policies = @(Arm-Rows "$vaultId/backupPolicies?api-version=2023-04-01" @'
value[].{id: id, days: to_string(properties.retentionPolicy.dailySchedule.retentionDuration.count || (properties.subProtectionPolicy[?policyType == 'Full'].retentionPolicy.dailySchedule.retentionDuration.count)[0] || '')}
'@)
    foreach ($p in $policies) {
        if (-not $p.id) { continue }
        $retention["$($p.id)".ToLowerInvariant()] = "$($p.days)"
    }
}

foreach ($vm in $vms) {
    if (-not $vm.id) { continue }
    $nameKey = "$($vm.name)".ToLowerInvariant()
    if (-not $itemPolicy.ContainsKey($nameKey)) { continue }
    $policyId = $itemPolicy[$nameKey]
    if (-not $policyId) { continue }
    $days = "$($retention[$policyId.ToLowerInvariant()])"
    if ($days -notmatch '^\d+$' -or [decimal]$days -le 0) { continue }
    if ([decimal]$days -ge $minDaysN) {
        Emit PASS $vm.id $vm.name $vm.location "VM $($vm.name) has a daily backup retention period of $days days (minimum required: $minDays)."
    } else {
        Emit FAIL $vm.id $vm.name $vm.location "VM $($vm.name) has insufficient daily backup retention period of $days days (minimum required: $minDays)."
    }
}
