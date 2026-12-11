#!/usr/bin/env bash
# storage_secure_transfer_required_is_enabled
# PASS when the storage account only accepts HTTPS (enableHttpsTrafficOnly).
# Evaluation is done entirely by az's JMESPath query.
source "${AZCC_LIB:?}/common.sh"

az_tsv storage account list --subscription "$SUBSCRIPTION_ID" --query "[].[
  (enableHttpsTrafficOnly == \`true\` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Storage account ', name, ' has secure transfer required ',
            (enableHttpsTrafficOnly == \`true\` && 'enabled') || 'disabled', '.'])
]" | emit_rows
