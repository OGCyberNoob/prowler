#!/usr/bin/env bash
# storage_account_public_network_access_disabled
# PASS when publicNetworkAccess is Disabled.
# Evaluation is done entirely by az's JMESPath query.
source "${AZCC_LIB:?}/common.sh"

az_tsv storage account list --subscription "$SUBSCRIPTION_ID" --query "[].[
  ((publicNetworkAccess == 'Disabled') && 'PASS') || 'FAIL',
  id, name, location,
  ((publicNetworkAccess == 'Disabled') && join('', ['Storage account ', name, ' has public network access disabled.'])) || join('', ['Storage account ', name, ' has public network access enabled.'])
]" | emit_rows
