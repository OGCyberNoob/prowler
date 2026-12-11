#!/usr/bin/env bash
# storage_account_key_access_disabled
# PASS when shared key access is disabled (allowSharedKeyAccess null counts as enabled).
# Evaluation is done entirely by az's JMESPath query.
source "${AZCC_LIB:?}/common.sh"

az_tsv storage account list --subscription "$SUBSCRIPTION_ID" --query "[].[
  ((allowSharedKeyAccess == \`false\`) && 'PASS') || 'FAIL',
  id, name, location,
  ((allowSharedKeyAccess == \`false\`) && join('', ['Storage account ', name, ' has shared key access disabled.'])) || join('', ['Storage account ', name, ' has shared key access enabled.'])
]" | emit_rows
