# recovery_vault_backup_policy_retention_adequate
# Every backup policy of every Recovery Services vault must keep daily backups
# for at least 30 days (Prowler's fixed MINIMUM_RETENTION_DAYS). One finding per
# policy (resource = policy id, name = vault/policy); FAIL for a vault with no
# policies. Retention = retentionPolicy.dailySchedule.retentionDuration.count, or
# for AzureWorkload policies (SQL/SAP HANA in VM) the "Full" sub-protection
# policy's daily retention. A vault whose policies cannot be read is reported
# on stderr and makes the check fail (ERROR) after the other vaults.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$MIN_DAYS = 30
$API = 'api-version=2024-04-01'

$policyQuery = @'
value[].{
  id: id, name: name,
  days: not_null(properties.retentionPolicy,
                 properties.subProtectionPolicy[?policyType == 'Full'] | [0].retentionPolicy
                ).dailySchedule.retentionDuration.count
}
'@

$vaults = @(Az-Json backup vault list --subscription $SUBSCRIPTION_ID `
    --query '[].{id: id, name: name, location: location}')

$failed = 0
foreach ($v in $vaults) {
    if (-not $v.id) { continue }
    if (-not (Rg-Selected $v.id)) { continue }
    $vaultName = $v.name
    $vaultLoc = $v.location
    try {
        $policies = @(Arm-Rows "$($v.id)/backupPolicies?$API" $policyQuery)
    } catch {
        [Console]::Error.WriteLine("ERROR: could not read backup policies of vault $vaultName")
        $failed = 1
        continue
    }
    if ($policies.Count -eq 0) {
        Emit FAIL $v.id $vaultName $vaultLoc "Recovery vault '$vaultName' has no backup policies configured."
        continue
    }
    foreach ($p in $policies) {
        if (-not $p.id) { continue }
        $polName = $p.name
        $daysStr = "$($p.days)"
        if ($daysStr -notmatch '^\d+$') {
            Emit FAIL $p.id "$vaultName/$polName" $vaultLoc "Backup policy '$polName' in vault '$vaultName' has no daily retention configured."
            continue
        }
        $days = [int]$daysStr
        if ($days -lt $MIN_DAYS) {
            Emit FAIL $p.id "$vaultName/$polName" $vaultLoc "Backup policy '$polName' in vault '$vaultName' has $days-day retention (minimum: $MIN_DAYS)."
        } else {
            Emit PASS $p.id "$vaultName/$polName" $vaultLoc "Backup policy '$polName' in vault '$vaultName' has $days-day retention."
        }
    }
}
# A bare `exit 1` would be lost by lib/run.ps1 (it runs the script with & and
# then exits 0), so throw to mark the check as ERROR.
if ($failed) { throw 'could not read backup policies of one or more vaults' }
