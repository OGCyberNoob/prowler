#!/usr/bin/env bash
# aiservices_account_public_network_access_disabled
# PASS when properties.publicNetworkAccess is Disabled (unset = enabled).
# Covers every Microsoft.CognitiveServices/accounts kind (Azure OpenAI,
# AI Foundry/AIServices, ...). Evaluation is done by az's JMESPath query.
source "${AZCC_LIB:?}/common.sh"

az_tsv cognitiveservices account list --subscription "$SUBSCRIPTION_ID" --query "[].[
  (properties.publicNetworkAccess == 'Disabled' && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['AI services account ', name, ' (kind ', kind || '', ') ',
    (properties.publicNetworkAccess == 'Disabled' && 'has public network access disabled.') || 'has public network access enabled.'])
]" | emit_rows
