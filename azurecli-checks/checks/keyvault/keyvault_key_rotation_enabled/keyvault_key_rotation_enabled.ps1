# keyvault_key_rotation_enabled
# PASS when a key's rotation policy has a "Rotate" lifetime action.
# Vaults and their keys are listed through ARM (management plane). Rotation
# policies only exist on the data plane, so they are read with
# `az keyvault key rotation-policy show` against the vault URI returned by ARM.
#   - 404 (no policy)                         -> FAIL (as in Prowler)
#   - any other data-plane error (no access,
#     vault firewall, private endpoint, ...)  -> MANUAL; the remaining keys of
#     that vault are reported MANUAL without further calls.
# Prowler reports FAIL when the data plane is unreachable; MANUAL is used here
# so an access problem is not mistaken for a missing rotation policy.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$vaults = @(Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.KeyVault/vaults?api-version=2023-07-01" `
    'value[].{id: id, name: name, location: location, uri: properties.vaultUri}')

foreach ($v in $vaults) {
    if (-not $v.id) { continue }
    if (-not (Rg-Selected $v.id)) { continue }
    $vaultUri = "$($v.uri)"

    try {
        $keys = @(Arm-Rows "$($v.id)/keys?api-version=2023-07-01" 'value[].{id: id, name: name, location: location}')
    } catch {
        Emit MANUAL $v.id $v.name $v.location "Could not list the keys of Key Vault $($v.name) through ARM."
        continue
    }

    $blocked = ''
    foreach ($k in $keys) {
        if (-not $k.id) { continue }
        $keyLoc = if ("$($k.location)") { $k.location } else { $v.location }
        $prefix = "Key $($k.name) in Key Vault $($v.name)"

        if (-not $vaultUri) {
            Emit FAIL $k.id $k.name $keyLoc "$prefix does not have a rotation policy set."
            continue
        }
        if ($blocked) {
            Emit MANUAL $k.id $k.name $keyLoc "${prefix}: rotation policy could not be read (data plane): $blocked"
            continue
        }

        $r = Az-Try keyvault key rotation-policy show --id "$($vaultUri -replace '/$', '')/keys/$($k.name)" `
            --query 'lifetimeActions[].action'
        if ($r.Ok) {
            if (@($r.Data | ForEach-Object { "$_" }) -contains 'rotate') {
                Emit PASS $k.id $k.name $keyLoc "$prefix has a rotation policy set."
            } else {
                Emit FAIL $k.id $k.name $keyLoc "$prefix does not have a rotation policy set."
            }
        } elseif ($r.Error -match 'not ?found|\(404\)|KeyNotFound' -and $r.Error -notmatch 'forbidden|unauthori|denied') {
            Emit FAIL $k.id $k.name $keyLoc "$prefix does not have a rotation policy set."
        } else {
            $blocked = ($r.Error -replace "`r?`n", ' ')
            $blocked = $blocked.Substring(0, [math]::Min(300, $blocked.Length))
            Emit MANUAL $k.id $k.name $keyLoc "${prefix}: rotation policy could not be read (data plane): $blocked"
        }
    }
}
