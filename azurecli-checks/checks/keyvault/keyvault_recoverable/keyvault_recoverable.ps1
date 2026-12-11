# keyvault_recoverable
# PASS when both soft delete and purge protection are enabled.
# Vaults are listed through ARM: `az keyvault list` omits the vault
# properties, so it cannot be used here. Evaluation is done by JMESPath.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$q = @'
value[].[
  ((properties.enableSoftDelete == `true` && properties.enablePurgeProtection == `true`) && 'PASS') || 'FAIL',
  id, name, location,
  ((properties.enableSoftDelete == `true` && properties.enablePurgeProtection == `true`) && join('', ['Keyvault ', name, ' is recoverable.'])) || join('', ['Keyvault ', name, ' is not recoverable.'])
]
'@
Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.KeyVault/vaults?api-version=2023-07-01" $q | Emit-Rows
