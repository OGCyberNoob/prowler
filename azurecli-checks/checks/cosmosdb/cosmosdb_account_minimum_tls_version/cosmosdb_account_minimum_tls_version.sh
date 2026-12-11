#!/usr/bin/env bash
# cosmosdb_account_minimum_tls_version
# PASS when minimalTlsVersion is Tls12 or Tls13 (missing/legacy fails).
# Evaluation is done entirely by az's JMESPath query (one az call).
source "${AZCC_LIB:?}/common.sh"

az_tsv cosmosdb list --subscription "$SUBSCRIPTION_ID" --query "[].[
  (contains(['Tls12', 'Tls13'], minimalTlsVersion || '') && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['CosmosDB account ', name, ' ',
            (contains(['Tls12', 'Tls13'], minimalTlsVersion || '') && 'enforces TLS 1.2 or higher.') || 'does not enforce TLS 1.2 or higher.'])
]" | emit_rows
