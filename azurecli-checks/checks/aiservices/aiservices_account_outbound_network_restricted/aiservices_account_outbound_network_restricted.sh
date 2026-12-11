#!/usr/bin/env bash
# aiservices_account_outbound_network_restricted
# PASS when properties.restrictOutboundNetworkAccess is true.
# Covers every Microsoft.CognitiveServices/accounts kind (Azure OpenAI,
# AI Foundry/AIServices, ...). Evaluation is done by az's JMESPath query.
source "${AZCC_LIB:?}/common.sh"

az_tsv cognitiveservices account list --subscription "$SUBSCRIPTION_ID" --query "[].[
  (properties.restrictOutboundNetworkAccess == \`true\` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['AI services account ', name, ' (kind ', kind || '', ') ',
    (properties.restrictOutboundNetworkAccess == \`true\` && 'restricts outbound network access to an allowed FQDN list.') || 'allows unrestricted outbound network access.'])
]" | emit_rows
