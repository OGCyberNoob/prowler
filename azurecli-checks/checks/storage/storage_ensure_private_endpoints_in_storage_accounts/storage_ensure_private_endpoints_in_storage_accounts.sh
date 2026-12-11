#!/usr/bin/env bash
# storage_ensure_private_endpoints_in_storage_accounts
# PASS when the account has at least one private endpoint connection.
# Evaluation is done entirely by az's JMESPath query.
source "${AZCC_LIB:?}/common.sh"

az_tsv storage account list --subscription "$SUBSCRIPTION_ID" --query "[].[
  ((length(privateEndpointConnections || \`[]\`) > \`0\`) && 'PASS') || 'FAIL',
  id, name, location,
  ((length(privateEndpointConnections || \`[]\`) > \`0\`) && join('', ['Storage account ', name, ' has private endpoint connections.'])) || join('', ['Storage account ', name, ' does not have private endpoint connections.'])
]" | emit_rows
