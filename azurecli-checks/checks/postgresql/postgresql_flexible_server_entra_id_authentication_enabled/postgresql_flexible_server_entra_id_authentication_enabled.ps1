# postgresql_flexible_server_entra_id_authentication_enabled
# PASS when authConfig.activeDirectoryAuth is Enabled and at least one
# Microsoft Entra administrator is configured.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$servers = @(Az-Json postgres flexible-server list --subscription $SUBSCRIPTION_ID `
    --query "[].{id: id, name: name, location: location, adAuth: authConfig.activeDirectoryAuth || 'Disabled'}")

foreach ($s in $servers) {
    if (-not $s.id) { continue }
    if (-not (Rg-Selected $s.id)) { continue }
    # -ne compares case-insensitively.
    if ("$($s.adAuth)" -ne 'Enabled') {
        Emit FAIL $s.id $s.name $s.location "Flexible Postgresql server $($s.name) has Microsoft Entra ID authentication disabled"
        continue
    }
    # Prowler treats a failure listing admins as "no admins".
    $raw = @(Az-JsonSoft postgres flexible-server microsoft-entra-admin list --subscription $SUBSCRIPTION_ID `
            -g (Rg-FromId $s.id) -s $s.name --query 'length(@)')
    $count = 0
    if ($raw.Count -gt 0 -and "$($raw[0])" -match '^\d+$') { $count = [long]"$($raw[0])" }
    if ($count -eq 0) {
        Emit FAIL $s.id $s.name $s.location "Flexible Postgresql server $($s.name) has Microsoft Entra ID authentication enabled but no Entra ID administrators configured"
    } else {
        $word = if ($count -eq 1) { 'administrator' } else { 'administrators' }
        Emit PASS $s.id $s.name $s.location "Flexible Postgresql server $($s.name) has Microsoft Entra ID authentication enabled with $count $word configured"
    }
}
