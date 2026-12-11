# aks_cluster_rbac_enabled
# PASS when Kubernetes RBAC is enabled (enableRbac).
. (Join-Path $env:AZCC_LIB 'common.ps1')

$q = @'
[?kubernetesVersion].[
  (enableRbac == `true` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['RBAC is ', (enableRbac == `true` && 'enabled') || 'not enabled',
            ' for cluster \'', name, '\'.'])
]
'@
Az-Json aks list --subscription $SUBSCRIPTION_ID --query $q | Emit-Rows
