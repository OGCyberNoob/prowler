# keyvault_logging_enabled
# PASS when at least one diagnostic setting of the vault enables the AuditEvent
# log category, or enables both the "audit" and "allLogs" category groups.
# Vaults are listed through ARM; diagnostic settings via az monitor (core).
. (Join-Path $env:AZCC_LIB 'common.ps1')

$vaults = @(Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.KeyVault/vaults?api-version=2023-07-01" `
    'value[].{id: id, name: name, location: location}')

$q = @'
length([?
  length((logs || `[]`)[?category == 'AuditEvent' && enabled == `true`]) > `0`
  || (length((logs || `[]`)[?categoryGroup == 'audit' && enabled == `true`]) > `0`
      && length((logs || `[]`)[?categoryGroup == 'allLogs' && enabled == `true`]) > `0`)
])
'@

foreach ($v in $vaults) {
    if (-not $v.id) { continue }
    if (-not (Rg-Selected $v.id)) { continue }
    $r = Az-Try monitor diagnostic-settings list --resource $v.id --query $q
    if (-not $r.Ok) {
        $msg = $r.Error.Substring(0, [math]::Min(300, $r.Error.Length))
        Emit MANUAL $v.id $v.name $v.location "Could not read the diagnostic settings of Key Vault $($v.name): $msg"
        continue
    }
    $n = if ($r.Data.Count -gt 0) { "$($r.Data[0])" } else { '' }
    if ($n -match '^\d+$' -and [int]$n -gt 0) {
        Emit PASS $v.id $v.name $v.location "Key Vault $($v.name) has a diagnostic setting with audit logging."
    } else {
        Emit FAIL $v.id $v.name $v.location "Key Vault $($v.name) does not have a diagnostic setting with audit logging."
    }
}
