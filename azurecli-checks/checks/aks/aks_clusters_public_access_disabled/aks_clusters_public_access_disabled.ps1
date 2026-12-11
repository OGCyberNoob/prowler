# aks_clusters_public_access_disabled
# Prowler logic: PASS when the cluster has a private FQDN (private API server)
# and at least one agent pool without a node public IP; FAIL otherwise.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$q = @'
[?kubernetesVersion].[
  (privateFqdn && length(agentPoolProfiles[?enableNodePublicIp != `true`] || `[]`) > `0` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Public access to nodes is ',
            (privateFqdn && length(agentPoolProfiles[?enableNodePublicIp != `true`] || `[]`) > `0` && 'disabled') || 'enabled',
            ' for cluster \'', name, '\'.'])
]
'@
Az-Json aks list --subscription $SUBSCRIPTION_ID --query $q | Emit-Rows
