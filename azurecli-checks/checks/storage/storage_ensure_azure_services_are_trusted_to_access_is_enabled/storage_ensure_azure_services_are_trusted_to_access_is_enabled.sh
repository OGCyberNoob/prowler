#!/usr/bin/env bash
# storage_ensure_azure_services_are_trusted_to_access_is_enabled
# PASS when the network rule bypass includes AzureServices (no rule set = default AzureServices).
# Evaluation is done entirely by az's JMESPath query.
source "${AZCC_LIB:?}/common.sh"

az_tsv storage account list --subscription "$SUBSCRIPTION_ID" --query "[].[
  ((networkRuleSet == null || networkRuleSet.bypass == null || contains(networkRuleSet.bypass, 'AzureServices')) && 'PASS') || 'FAIL',
  id, name, location,
  ((networkRuleSet == null || networkRuleSet.bypass == null || contains(networkRuleSet.bypass, 'AzureServices')) && join('', ['Storage account ', name, ' allows trusted Microsoft services to access this storage account.'])) || join('', ['Storage account ', name, ' does not allow trusted Microsoft services to access this storage account.'])
]" | emit_rows
