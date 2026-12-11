#!/usr/bin/env bash
# cosmosdb_account_firewall_use_selected_networks
# PASS when isVirtualNetworkFilterEnabled is true (selected networks only).
# Evaluation is done entirely by az's JMESPath query (one az call).
source "${AZCC_LIB:?}/common.sh"

az_tsv cosmosdb list --subscription "$SUBSCRIPTION_ID" --query "[].[
  (isVirtualNetworkFilterEnabled == \`true\` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['CosmosDB account ', name, ' ',
            (isVirtualNetworkFilterEnabled == \`true\` && 'has firewall rules that allow access only from selected networks.') || 'has firewall rules that allow access from all networks.'])
]" | emit_rows
