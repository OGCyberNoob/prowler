# monitor_storage_account_with_activity_logs_cmk_encrypted
# For every subscription diagnostic setting that exports to a storage account,
# the storage account (matched by name within the subscription, as Prowler
# does) must not use Microsoft-managed keys (encryption.keySource).
# One finding per (diagnostic setting, matching storage account).
. (Join-Path $env:AZCC_LIB 'common.ps1')

$targets = @(Az-Json monitor diagnostic-settings subscription list --subscription $SUBSCRIPTION_ID `
    --query 'value[?storageAccountId].storageAccountId')
if ($targets.Count -eq 0) { return }

$accounts = @(Az-Json storage account list --subscription $SUBSCRIPTION_ID `
    --query '[].{id: id, name: name, location: location, keySource: encryption.keySource}')

foreach ($target in $targets) {
    if (-not "$target") { continue }
    $targetName = ("$target" -split '/')[-1]
    foreach ($sa in $accounts) {
        if (-not $sa.id -or $sa.name -cne $targetName) { continue }
        if ($sa.keySource -ceq 'Microsoft.Storage') {
            Emit FAIL $sa.id $sa.name $sa.location `
                "Storage account $($sa.name) storing activity log in the subscription is not encrypted with Customer Managed Key."
        } else {
            Emit PASS $sa.id $sa.name $sa.location `
                "Storage account $($sa.name) storing activity log in the subscription is encrypted with Customer Managed Key or not necessary."
        }
    }
}
