#!/usr/bin/env bash
# storage_blob_public_access_level_is_disabled
# PASS when allowBlobPublicAccess is not true (null counts as disabled, as in Prowler).
# Evaluation is done entirely by az's JMESPath query.
source "${AZCC_LIB:?}/common.sh"

az_tsv storage account list --subscription "$SUBSCRIPTION_ID" --query "[].[
  ((allowBlobPublicAccess != \`true\`) && 'PASS') || 'FAIL',
  id, name, location,
  ((allowBlobPublicAccess != \`true\`) && join('', ['Storage account ', name, ' has allow blob public access disabled.'])) || join('', ['Storage account ', name, ' has allow blob public access enabled.'])
]" | emit_rows
