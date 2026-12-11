#!/usr/bin/env bash
# aks_cluster_azure_monitor_enabled
# PASS when Azure Monitor managed Prometheus metrics are enabled
# (azureMonitorProfile.metrics.enabled).
source "${AZCC_LIB:?}/common.sh"

az_tsv aks list --subscription "$SUBSCRIPTION_ID" --query "[?kubernetesVersion].[
  (azureMonitorProfile.metrics.enabled == \`true\` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Cluster \'', name, '\' ',
            (azureMonitorProfile.metrics.enabled == \`true\` && 'has') || 'does not have',
            ' Azure Monitor managed Prometheus metrics enabled.'])
]" | emit_rows
