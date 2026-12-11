# monitor_storage_account_with_activity_logs_is_private
# For every subscription diagnostic setting that exports to a storage account,
# the storage account (matched by name within the subscription, as Prowler
# does) must have blob public access disabled (allowBlobPublicAccess).
# One finding per (diagnostic setting, matching storage account).
. (Join-Path $env:AZCC_LIB 'common.ps1')

$targets = @(Az-Json monitor diagnostic-settings subscription list --subscription $SUBSCRIPTION_ID `
    --query 'value[?storageAccountId].storageAccountId')
if ($targets.Count -eq 0) { return }

$accounts = @(Az-Json storage account list --subscription $SUBSCRIPTION_ID `
    --query '[].{id: id, name: name, location: location, allowBlobPublicAccess: allowBlobPublicAccess}')

foreach ($target in $targets) {
    if (-not "$target") { continue }
    $targetName = ("$target" -split '/')[-1]
    foreach ($sa in $accounts) {
        if (-not $sa.id -or $sa.name -cne $targetName) { continue }
        if ($sa.allowBlobPublicAccess -eq $true) {
            Emit FAIL $sa.id $sa.name $sa.location `
                "Blob public access enabled in storage account $($sa.name) storing activity logs in the subscription."
        } else {
            Emit PASS $sa.id $sa.name $sa.location `
                "Blob public access disabled in storage account $($sa.name) storing activity logs in the subscription."
        }
    }
}
