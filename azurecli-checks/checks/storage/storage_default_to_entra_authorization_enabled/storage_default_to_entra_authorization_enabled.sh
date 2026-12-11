#!/usr/bin/env bash
# storage_default_to_entra_authorization_enabled
# PASS when defaultToOAuthAuthentication is true (null counts as disabled).
# Evaluation is done entirely by az's JMESPath query.
source "${AZCC_LIB:?}/common.sh"

az_tsv storage account list --subscription "$SUBSCRIPTION_ID" --query "[].[
  ((defaultToOAuthAuthentication == \`true\`) && 'PASS') || 'FAIL',
  id, name, location,
  ((defaultToOAuthAuthentication == \`true\`) && join('', ['Default to Microsoft Entra authorization is enabled for storage account ', name, '.'])) || join('', ['Default to Microsoft Entra authorization is not enabled for storage account ', name, '.'])
]" | emit_rows
