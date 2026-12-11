#!/usr/bin/env bash
# cosmosdb_account_backup_policy_continuous
# PASS when backupPolicy.type is Continuous (missing policy fails).
# Evaluation is done entirely by az's JMESPath query (one az call).
source "${AZCC_LIB:?}/common.sh"

az_tsv cosmosdb list --subscription "$SUBSCRIPTION_ID" --query "[].[
  (backupPolicy.type == 'Continuous' && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['CosmosDB account ', name, ' ',
            (backupPolicy.type == 'Continuous' && 'uses continuous backup policy.') || 'does not use continuous backup policy.'])
]" | emit_rows
