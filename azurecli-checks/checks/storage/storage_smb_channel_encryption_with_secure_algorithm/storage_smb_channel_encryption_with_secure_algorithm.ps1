# storage_smb_channel_encryption_with_secure_algorithm
# PASS when every SMB channel encryption algorithm allowed on the account's file
# service is in the recommended list (config recommended_smb_channel_encryption_algorithms,
# default AES-256-GCM). No channel encryption configured -> FAIL.
# File service properties are read through ARM (management plane). Accounts
# whose kind does not support Azure Files (BlockBlobStorage, BlobStorage) are
# skipped, as in Prowler. The finding resource is the account's file service.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$recommended = Cfg 'recommended_smb_channel_encryption_algorithms' 'AES-256-GCM'
# same matching as the bash check: comma-separated, compared case-insensitively
$recommendedList = @($recommended -split ',')
$prettyRecommended = $recommended.Replace(',', ', ')

$accounts = @(Az-Json storage account list --subscription $SUBSCRIPTION_ID `
    --query "[?kind != 'BlockBlobStorage' && kind != 'BlobStorage'].{id: id, name: name, location: location}")

foreach ($a in $accounts) {
    if (-not (Rg-Selected $a.id)) { continue }
    $r = Az-Try rest --method get --url "$ARM_URL$($a.id)/fileServices/default?api-version=2023-05-01" `
        --query '{id: id, raw: properties.protocolSettings.smb.channelEncryption}'
    if (-not $r.Ok) {
        if ($r.Error -like '*not supported for the account*') { continue }
        $msg = $r.Error.Substring(0, [math]::Min(300, $r.Error.Length))
        Emit MANUAL $a.id $a.name $a.location "Could not read file service properties of storage account $($a.name): $msg"
        continue
    }
    $fs = $r.Data | Select-Object -First 1
    $current = @("$($fs.raw)" -split ';' | Where-Object { $_ })
    $insecure = @($current | Where-Object { $recommendedList -notcontains $_ })
    $prettyCurrent = $current -join ', '
    if ($current.Count -eq 0) {
        Emit FAIL $fs.id $a.name $a.location "Storage account $($a.name) does not have SMB channel encryption enabled for file shares."
    } elseif ($insecure.Count -eq 0) {
        Emit PASS $fs.id $a.name $a.location "Storage account $($a.name) only allows secure algorithms for SMB channel encryption on file shares since it supports $prettyCurrent."
    } else {
        Emit FAIL $fs.id $a.name $a.location "Storage account $($a.name) allows insecure algorithms for SMB channel encryption on file shares since it supports $prettyCurrent and only $prettyRecommended is recommended."
    }
}
