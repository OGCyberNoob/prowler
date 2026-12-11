# aks_clusters_created_with_private_nodes
# FAIL when any agent pool has enableNodePublicIp set; PASS otherwise.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$q = @'
[?kubernetesVersion].[
  (length(agentPoolProfiles[?enableNodePublicIp == `true`] || `[]`) > `0` && 'FAIL') || 'PASS',
  id, name, location,
  join('', ['Cluster \'', name, '\' ',
            (length(agentPoolProfiles[?enableNodePublicIp == `true`] || `[]`) > `0` && 'was not') || 'was',
            ' created with private nodes.'])
]
'@
Az-Json aks list --subscription $SUBSCRIPTION_ID --query $q | Emit-Rows
