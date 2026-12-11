#!/usr/bin/env bash
# keyvault_private_endpoints
# PASS when the vault has at least one private endpoint connection.
# Vaults are listed through ARM: `az keyvault list` omits the vault
# properties, so it cannot be used here. Evaluation is done by JMESPath.
source "${AZCC_LIB:?}/common.sh"

arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.KeyVault/vaults?api-version=2023-07-01" "value[].[
  ((length(properties.privateEndpointConnections || \`[]\`) > \`0\`) && 'PASS') || 'FAIL',
  id, name, location,
  ((length(properties.privateEndpointConnections || \`[]\`) > \`0\`) && join('', ['Keyvault ', name, ' is using private endpoints.'])) || join('', ['Keyvault ', name, ' is not using private endpoints.'])
]" | emit_rows
