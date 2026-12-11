#!/usr/bin/env bash
# storage_ensure_encryption_with_customer_managed_keys
# PASS when encryption.keySource is Microsoft.Keyvault (customer-managed keys).
# Evaluation is done entirely by az's JMESPath query.
source "${AZCC_LIB:?}/common.sh"

az_tsv storage account list --subscription "$SUBSCRIPTION_ID" --query "[].[
  ((encryption.keySource == 'Microsoft.Keyvault') && 'PASS') || 'FAIL',
  id, name, location,
  ((encryption.keySource == 'Microsoft.Keyvault') && join('', ['Storage account ', name, ' encrypts with CMKs.'])) || join('', ['Storage account ', name, ' does not encrypt with CMKs.'])
]" | emit_rows
