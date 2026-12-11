# app_function_vnet_integration_enabled
# Function apps: PASS when virtual network integration (virtualNetworkSubnetId) is set.
. (Join-Path $env:AZCC_LIB 'common.ps1')

Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.Web/sites?api-version=2023-12-01" @'
value[?starts_with(kind || '', 'functionapp')].[
  (virtualNetworkSubnetId && 'PASS') || 'FAIL',
  id, name, location,
  (virtualNetworkSubnetId && join('', ['Function ', name, ' has Virtual Network integration enabled with subnet \'', virtualNetworkSubnetId, '\' enabled.'])) || join('', ['Function ', name, ' does not have virtual network integration enabled.'])
]
'@ | Emit-Rows
