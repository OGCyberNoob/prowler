# storage_ensure_file_shares_soft_delete_is_enabled
# PASS when file share soft delete (shareDeleteRetentionPolicy) is enabled.
# File service properties are read through ARM (management plane). Accounts
# whose kind does not support Azure Files (BlockBlobStorage, BlobStorage) are
# skipped, as in Prowler. The finding resource is the account's file service.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$accounts = @(Az-Json storage account list --subscription $SUBSCRIPTION_ID `
    --query "[?kind != 'BlockBlobStorage' && kind != 'BlobStorage'].{id: id, name: name, location: location}")

foreach ($a in $accounts) {
    if (-not (Rg-Selected $a.id)) { continue }
    $r = Az-Try rest --method get --url "$ARM_URL$($a.id)/fileServices/default?api-version=2023-05-01" `
        --query '{id: id, enabled: properties.shareDeleteRetentionPolicy.enabled, days: properties.shareDeleteRetentionPolicy.days}'
    if (-not $r.Ok) {
        if ($r.Error -like '*not supported for the account*') { continue }
        $msg = $r.Error.Substring(0, [math]::Min(300, $r.Error.Length))
        Emit MANUAL $a.id $a.name $a.location "Could not read file service properties of storage account $($a.name): $msg"
        continue
    }
    $fs = $r.Data | Select-Object -First 1
    if ($fs.enabled -eq $true) {
        $days = if ($null -ne $fs.days) { $fs.days } else { 0 }
        Emit PASS $fs.id $a.name $a.location "File share soft delete is enabled for storage account $($a.name) with a retention period of $days days."
    } else {
        Emit FAIL $fs.id $a.name $a.location "File share soft delete is not enabled for storage account $($a.name)."
    }
}
