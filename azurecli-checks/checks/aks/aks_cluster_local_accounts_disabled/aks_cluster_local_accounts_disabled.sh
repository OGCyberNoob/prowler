#!/usr/bin/env bash
# aks_cluster_local_accounts_disabled
# PASS when disableLocalAccounts is true.
source "${AZCC_LIB:?}/common.sh"

az_tsv aks list --subscription "$SUBSCRIPTION_ID" --query "[?kubernetesVersion].[
  (disableLocalAccounts == \`true\` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Cluster \'', name, '\' has local accounts ',
            (disableLocalAccounts == \`true\` && 'disabled.') || 'enabled.'])
]" | emit_rows
