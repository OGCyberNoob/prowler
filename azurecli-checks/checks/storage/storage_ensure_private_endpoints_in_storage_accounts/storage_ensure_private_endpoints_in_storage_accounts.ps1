# storage_ensure_private_endpoints_in_storage_accounts
# PASS when the account has at least one private endpoint connection.
# Evaluation is done entirely by az's JMESPath query.
. (Join-Path $env:AZCC_LIB 'common.ps1')

Az-Json storage account list --subscription $SUBSCRIPTION_ID --query @'
[].[
  ((length(privateEndpointConnections || `[]`) > `0`) && 'PASS') || 'FAIL',
  id, name, location,
  ((length(privateEndpointConnections || `[]`) > `0`) && join('', ['Storage account ', name, ' has private endpoint connections.'])) || join('', ['Storage account ', name, ' does not have private endpoint connections.'])
]
'@ | Emit-Rows
