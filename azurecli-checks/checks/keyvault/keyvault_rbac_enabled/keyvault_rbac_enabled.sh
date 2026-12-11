#!/usr/bin/env bash
# keyvault_rbac_enabled
# PASS when the vault uses Azure RBAC (enableRbacAuthorization) instead of access policies.
# Vaults are listed through ARM: `az keyvault list` omits the vault
# properties, so it cannot be used here. Evaluation is done by JMESPath.
source "${AZCC_LIB:?}/common.sh"

arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.KeyVault/vaults?api-version=2023-07-01" "value[].[
  ((properties.enableRbacAuthorization == \`true\`) && 'PASS') || 'FAIL',
  id, name, location,
  ((properties.enableRbacAuthorization == \`true\`) && join('', ['Keyvault ', name, ' is using RBAC for access control.'])) || join('', ['Keyvault ', name, ' is not using RBAC for access control.'])
]" | emit_rows
