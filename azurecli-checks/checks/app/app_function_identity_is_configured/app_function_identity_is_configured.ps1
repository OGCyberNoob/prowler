# app_function_identity_is_configured
# Function apps: PASS when a managed identity is configured.
. (Join-Path $env:AZCC_LIB 'common.ps1')

Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.Web/sites?api-version=2023-12-01" @'
value[?starts_with(kind || '', 'functionapp')].[
  (identity.type != null && identity.type != 'None' && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Function ', name, ' ', (identity.type != null && identity.type != 'None' && join('', ['has a ', identity.type, ' identity enabled.'])) || 'does not have a managed identity enabled.'])
]
'@ | Emit-Rows
