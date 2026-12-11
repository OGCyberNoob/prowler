#!/usr/bin/env bash
# cosmosdb_account_use_aad_and_rbac
# PASS when disableLocalAuth is true (keys disabled, Entra ID + RBAC only).
# Evaluation is done entirely by az's JMESPath query (one az call).
source "${AZCC_LIB:?}/common.sh"

az_tsv cosmosdb list --subscription "$SUBSCRIPTION_ID" --query "[].[
  (disableLocalAuth == \`true\` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['CosmosDB account ', name, ' ',
            (disableLocalAuth == \`true\` && 'is using AAD and RBAC.') || 'is not using AAD and RBAC.'])
]" | emit_rows
