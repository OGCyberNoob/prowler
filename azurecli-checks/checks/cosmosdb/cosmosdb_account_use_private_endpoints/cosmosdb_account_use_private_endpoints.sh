#!/usr/bin/env bash
# cosmosdb_account_use_private_endpoints
# PASS when the account has at least one private endpoint connection (any state, as in Prowler).
# Evaluation is done entirely by az's JMESPath query (one az call).
source "${AZCC_LIB:?}/common.sh"

az_tsv cosmosdb list --subscription "$SUBSCRIPTION_ID" --query "[].[
  (length(privateEndpointConnections || \`[]\`) > \`0\` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['CosmosDB account ', name, ' ',
            (length(privateEndpointConnections || \`[]\`) > \`0\` && 'is using private endpoints connections.') || 'is not using private endpoints connections.'])
]" | emit_rows
