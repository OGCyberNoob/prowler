# aks_cluster_local_accounts_disabled
# PASS when disableLocalAccounts is true.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$q = @'
[?kubernetesVersion].[
  (disableLocalAccounts == `true` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Cluster \'', name, '\' has local accounts ',
            (disableLocalAccounts == `true` && 'disabled.') || 'enabled.'])
]
'@
Az-Json aks list --subscription $SUBSCRIPTION_ID --query $q | Emit-Rows
