#!/usr/bin/env bash
# keyvault_access_only_through_private_endpoints
# Only vaults with private endpoint connections are evaluated: PASS when their public network access is Disabled.
# Vaults are listed through ARM: `az keyvault list` omits the vault
# properties, so it cannot be used here. Evaluation is done by JMESPath.
source "${AZCC_LIB:?}/common.sh"

arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.KeyVault/vaults?api-version=2023-07-01" "value[?length(properties.privateEndpointConnections || \`[]\`) > \`0\`].[
  ((properties.publicNetworkAccess == 'Disabled') && 'PASS') || 'FAIL',
  id, name, location,
  ((properties.publicNetworkAccess == 'Disabled') && join('', ['Keyvault ', name, ' has public network access disabled and is using private endpoints.'])) || join('', ['Keyvault ', name, ' has public network access enabled while using private endpoints.'])
]" | emit_rows
