# aks_cluster_azure_monitor_enabled
# PASS when Azure Monitor managed Prometheus metrics are enabled
# (azureMonitorProfile.metrics.enabled).
. (Join-Path $env:AZCC_LIB 'common.ps1')

$q = @'
[?kubernetesVersion].[
  (azureMonitorProfile.metrics.enabled == `true` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Cluster \'', name, '\' ',
            (azureMonitorProfile.metrics.enabled == `true` && 'has') || 'does not have',
            ' Azure Monitor managed Prometheus metrics enabled.'])
]
'@
Az-Json aks list --subscription $SUBSCRIPTION_ID --query $q | Emit-Rows
