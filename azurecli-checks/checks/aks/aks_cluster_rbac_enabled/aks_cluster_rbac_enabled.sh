#!/usr/bin/env bash
# aks_cluster_rbac_enabled
# PASS when Kubernetes RBAC is enabled (enableRbac).
source "${AZCC_LIB:?}/common.sh"

az_tsv aks list --subscription "$SUBSCRIPTION_ID" --query "[?kubernetesVersion].[
  (enableRbac == \`true\` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['RBAC is ', (enableRbac == \`true\` && 'enabled') || 'not enabled',
            ' for cluster \'', name, '\'.'])
]" | emit_rows
