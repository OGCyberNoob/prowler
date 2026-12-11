#!/usr/bin/env bash
# aks_cluster_defender_enabled
# PASS when the Defender security monitoring profile is enabled on the cluster
# (securityProfile.defender.securityMonitoring.enabled).
source "${AZCC_LIB:?}/common.sh"

az_tsv aks list --subscription "$SUBSCRIPTION_ID" --query "[?kubernetesVersion].[
  (securityProfile.defender.securityMonitoring.enabled == \`true\` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Cluster \'', name, '\' ',
            (securityProfile.defender.securityMonitoring.enabled == \`true\` && 'has') || 'does not have',
            ' Defender for Containers enabled.'])
]" | emit_rows
