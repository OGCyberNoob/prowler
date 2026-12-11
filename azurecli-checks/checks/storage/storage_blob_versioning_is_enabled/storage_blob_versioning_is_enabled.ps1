# storage_blob_versioning_is_enabled
# PASS when blob versioning (isVersioningEnabled) is on.
# Blob service properties are read through ARM (management plane), so no
# data-plane access or storage firewall exception is needed. Accounts whose
# kind does not support blob (FileStorage) are skipped, as in Prowler.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$accounts = @(Az-Json storage account list --subscription $SUBSCRIPTION_ID `
    --query "[?kind != 'FileStorage'].{id: id, name: name, location: location}")

foreach ($a in $accounts) {
    if (-not (Rg-Selected $a.id)) { continue }
    $r = Az-Try rest --method get --url "$ARM_URL$($a.id)/blobServices/default?api-version=2023-05-01" `
        --query 'properties.isVersioningEnabled'
    if (-not $r.Ok) {
        if ($r.Error -like '*not supported for the account*') { continue }
        $msg = $r.Error.Substring(0, [math]::Min(300, $r.Error.Length))
        Emit MANUAL $a.id $a.name $a.location "Could not read blob service properties of storage account $($a.name): $msg"
        continue
    }
    if ($r.Data.Count -gt 0 -and $r.Data[0] -eq $true) {
        Emit PASS $a.id $a.name $a.location "Storage account $($a.name) has blob versioning enabled."
    } else {
        Emit FAIL $a.id $a.name $a.location "Storage account $($a.name) does not have blob versioning enabled."
    }
}
