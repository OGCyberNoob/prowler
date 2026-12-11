# databricks_workspace_public_network_access_disabled
# PASS when properties.publicNetworkAccess is Disabled (missing counts as enabled).
# Workspaces are listed through ARM (no extension).
. (Join-Path $env:AZCC_LIB 'common.ps1')

Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.Databricks/workspaces?api-version=2023-02-01" @'
value[].[
  (properties.publicNetworkAccess == 'Disabled' && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Databricks workspace ', name, ' has public network access ',
            (properties.publicNetworkAccess == 'Disabled' && 'disabled.') || 'enabled.'])
]
'@ | Emit-Rows
