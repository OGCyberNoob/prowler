#!/usr/bin/env bash
# storage_default_network_access_rule_is_denied
# FAIL when the network rule set default action is Allow.
# Evaluation is done entirely by az's JMESPath query.
source "${AZCC_LIB:?}/common.sh"

az_tsv storage account list --subscription "$SUBSCRIPTION_ID" --query "[].[
  ((networkRuleSet.defaultAction != 'Allow') && 'PASS') || 'FAIL',
  id, name, location,
  ((networkRuleSet.defaultAction != 'Allow') && join('', ['Storage account ', name, ' has network access rule set to Deny.'])) || join('', ['Storage account ', name, ' has network access rule set to Allow.'])
]" | emit_rows
