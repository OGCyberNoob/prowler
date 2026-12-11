#!/usr/bin/env bash
# keyvault_recoverable
# PASS when both soft delete and purge protection are enabled.
# Vaults are listed through ARM: `az keyvault list` omits the vault
# properties, so it cannot be used here. Evaluation is done by JMESPath.
source "${AZCC_LIB:?}/common.sh"

arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.KeyVault/vaults?api-version=2023-07-01" "value[].[
  ((properties.enableSoftDelete == \`true\` && properties.enablePurgeProtection == \`true\`) && 'PASS') || 'FAIL',
  id, name, location,
  ((properties.enableSoftDelete == \`true\` && properties.enablePurgeProtection == \`true\`) && join('', ['Keyvault ', name, ' is recoverable.'])) || join('', ['Keyvault ', name, ' is not recoverable.'])
]" | emit_rows
