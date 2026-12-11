#!/usr/bin/env bash
# cosmosdb_account_automatic_failover_enabled
# PASS when enableAutomaticFailover is true.
# Evaluation is done entirely by az's JMESPath query (one az call).
source "${AZCC_LIB:?}/common.sh"

az_tsv cosmosdb list --subscription "$SUBSCRIPTION_ID" --query "[].[
  (enableAutomaticFailover == \`true\` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['CosmosDB account ', name, ' ',
            (enableAutomaticFailover == \`true\` && 'has automatic failover enabled.') || 'does not have automatic failover enabled.'])
]" | emit_rows
