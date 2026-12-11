#!/usr/bin/env bash
# storage_cross_tenant_replication_disabled
# PASS when allowCrossTenantReplication is false (null counts as enabled).
# Evaluation is done entirely by az's JMESPath query.
source "${AZCC_LIB:?}/common.sh"

az_tsv storage account list --subscription "$SUBSCRIPTION_ID" --query "[].[
  ((allowCrossTenantReplication == \`false\`) && 'PASS') || 'FAIL',
  id, name, location,
  ((allowCrossTenantReplication == \`false\`) && join('', ['Storage account ', name, ' has cross-tenant replication disabled.'])) || join('', ['Storage account ', name, ' has cross-tenant replication enabled.'])
]" | emit_rows
