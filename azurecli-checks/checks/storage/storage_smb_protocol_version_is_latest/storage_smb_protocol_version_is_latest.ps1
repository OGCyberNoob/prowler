# storage_smb_protocol_version_is_latest
# PASS when the account's file service allows only the latest SMB version
# (SMB3.1.1). Accounts with no explicit SMB version list are skipped, as in
# Prowler. File service properties are read through ARM (management plane).
# Accounts whose kind does not support Azure Files are skipped.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$LATEST_SMB_VERSION = 'SMB3.1.1'

$accounts = @(Az-Json storage account list --subscription $SUBSCRIPTION_ID `
    --query "[?kind != 'BlockBlobStorage' && kind != 'BlobStorage'].{id: id, name: name, location: location}")

foreach ($a in $accounts) {
    if (-not (Rg-Selected $a.id)) { continue }
    $r = Az-Try rest --method get --url "$ARM_URL$($a.id)/fileServices/default?api-version=2023-05-01" `
        --query '{id: id, raw: properties.protocolSettings.smb.versions}'
    if (-not $r.Ok) {
        if ($r.Error -like '*not supported for the account*') { continue }
        $msg = $r.Error.Substring(0, [math]::Min(300, $r.Error.Length))
        Emit MANUAL $a.id $a.name $a.location "Could not read file service properties of storage account $($a.name): $msg"
        continue
    }
    $fs = $r.Data | Select-Object -First 1
    $raw = "$($fs.raw)"
    if (-not $raw) { continue }
    if ($raw.EndsWith(';')) { $raw = $raw.Substring(0, $raw.Length - 1) }
    $versions = @($raw -split ';')
    if ($versions.Count -eq 1 -and $versions[0] -ceq $LATEST_SMB_VERSION) {
        Emit PASS $fs.id $a.name $a.location "Storage account $($a.name) allows only the latest SMB protocol version ($LATEST_SMB_VERSION) for file shares."
    } else {
        Emit FAIL $fs.id $a.name $a.location "Storage account $($a.name) allows SMB protocol versions: $($versions -join ', '). Only the latest SMB protocol version ($LATEST_SMB_VERSION) should be allowed."
    }
}
