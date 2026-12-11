# databricks_workspace_vnet_injection_enabled
# PASS when the workspace is deployed in a customer-managed VNet
# (parameters.customVirtualNetworkId.value is set). ARM listing (no extension).
. (Join-Path $env:AZCC_LIB 'common.ps1')

Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.Databricks/workspaces?api-version=2023-02-01" @'
value[].[
  (properties.parameters.customVirtualNetworkId.value && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Databricks workspace ', name, ' ',
    (properties.parameters.customVirtualNetworkId.value
      && join('', ['is deployed in a customer-managed VNet (', properties.parameters.customVirtualNetworkId.value, ').']))
    || 'is not deployed in a customer-managed VNet (VNet Injection is not enabled).'])
]
'@ | Emit-Rows
