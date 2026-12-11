# aks_cluster_defender_enabled
# PASS when the Defender security monitoring profile is enabled on the cluster
# (securityProfile.defender.securityMonitoring.enabled).
. (Join-Path $env:AZCC_LIB 'common.ps1')

$q = @'
[?kubernetesVersion].[
  (securityProfile.defender.securityMonitoring.enabled == `true` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Cluster \'', name, '\' ',
            (securityProfile.defender.securityMonitoring.enabled == `true` && 'has') || 'does not have',
            ' Defender for Containers enabled.'])
]
'@
Az-Json aks list --subscription $SUBSCRIPTION_ID --query $q | Emit-Rows
