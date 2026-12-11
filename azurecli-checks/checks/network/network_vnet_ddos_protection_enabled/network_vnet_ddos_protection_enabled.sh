#!/usr/bin/env bash
# network_vnet_ddos_protection_enabled
# PASS when the virtual network has DDoS Network Protection enabled
# (enableDdosProtection).
source "${AZCC_LIB:?}/common.sh"

az_tsv network vnet list --subscription "$SUBSCRIPTION_ID" --query "[].[
  (enableDdosProtection == \`true\` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Virtual network \'', name, '\' ',
            (enableDdosProtection == \`true\` && 'has DDoS protection enabled.') || 'does not have DDoS protection enabled.'])
]" | emit_rows
