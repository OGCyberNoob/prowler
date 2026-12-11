#!/usr/bin/env bash
# aks_clusters_created_with_private_nodes
# FAIL when any agent pool has enableNodePublicIp set; PASS otherwise.
source "${AZCC_LIB:?}/common.sh"

az_tsv aks list --subscription "$SUBSCRIPTION_ID" --query "[?kubernetesVersion].[
  (length(agentPoolProfiles[?enableNodePublicIp == \`true\`] || \`[]\`) > \`0\` && 'FAIL') || 'PASS',
  id, name, location,
  join('', ['Cluster \'', name, '\' ',
            (length(agentPoolProfiles[?enableNodePublicIp == \`true\`] || \`[]\`) > \`0\` && 'was not') || 'was',
            ' created with private nodes.'])
]" | emit_rows
