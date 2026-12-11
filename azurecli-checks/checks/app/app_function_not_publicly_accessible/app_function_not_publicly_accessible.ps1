# app_function_not_publicly_accessible
# Function apps: PASS when publicNetworkAccess is Disabled.
. (Join-Path $env:AZCC_LIB 'common.ps1')

Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.Web/sites?api-version=2023-12-01" @'
value[?starts_with(kind || '', 'functionapp')].[
  (publicNetworkAccess == 'Disabled' && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Function ', name, ' ', (publicNetworkAccess == 'Disabled' && 'is not') || 'is', ' publicly accessible.'])
]
'@ | Emit-Rows
