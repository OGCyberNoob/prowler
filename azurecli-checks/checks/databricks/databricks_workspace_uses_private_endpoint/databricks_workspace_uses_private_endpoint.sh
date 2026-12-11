#!/usr/bin/env bash
# databricks_workspace_uses_private_endpoint
# PASS when at least one private endpoint connection is Approved (pending,
# rejected and disconnected connections carry no traffic).
# Workspaces are listed through ARM (no extension).
source "${AZCC_LIB:?}/common.sh"

arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Databricks/workspaces?api-version=2023-02-01" "value[].[
  (length((properties.privateEndpointConnections || \`[]\`)[?contains(['Approved', 'approved', 'APPROVED'], properties.privateLinkServiceConnectionState.status || '')]) > \`0\` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Databricks workspace ', name, ' has ',
            (length((properties.privateEndpointConnections || \`[]\`)[?contains(['Approved', 'approved', 'APPROVED'], properties.privateLinkServiceConnectionState.status || '')]) > \`0\` && 'an approved') || 'no approved',
            ' private endpoint connection.'])
]" | emit_rows
