#!/usr/bin/env bash
# aks_clusters_public_access_disabled
# Prowler logic: PASS when the cluster has a private FQDN (private API server)
# and at least one agent pool without a node public IP; FAIL otherwise.
source "${AZCC_LIB:?}/common.sh"

az_tsv aks list --subscription "$SUBSCRIPTION_ID" --query "[?kubernetesVersion].[
  (privateFqdn && length(agentPoolProfiles[?enableNodePublicIp != \`true\`] || \`[]\`) > \`0\` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Public access to nodes is ',
            (privateFqdn && length(agentPoolProfiles[?enableNodePublicIp != \`true\`] || \`[]\`) > \`0\` && 'disabled') || 'enabled',
            ' for cluster \'', name, '\'.'])
]" | emit_rows
