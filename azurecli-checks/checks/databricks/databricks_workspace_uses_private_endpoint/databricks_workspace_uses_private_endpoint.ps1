# databricks_workspace_uses_private_endpoint
# PASS when at least one private endpoint connection is Approved (pending,
# rejected and disconnected connections carry no traffic).
# Workspaces are listed through ARM (no extension).
. (Join-Path $env:AZCC_LIB 'common.ps1')

Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.Databricks/workspaces?api-version=2023-02-01" @'
value[].[
  (length((properties.privateEndpointConnections || `[]`)[?contains(['Approved', 'approved', 'APPROVED'], properties.privateLinkServiceConnectionState.status || '')]) > `0` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Databricks workspace ', name, ' has ',
            (length((properties.privateEndpointConnections || `[]`)[?contains(['Approved', 'approved', 'APPROVED'], properties.privateLinkServiceConnectionState.status || '')]) > `0` && 'an approved') || 'no approved',
            ' private endpoint connection.'])
]
'@ | Emit-Rows
