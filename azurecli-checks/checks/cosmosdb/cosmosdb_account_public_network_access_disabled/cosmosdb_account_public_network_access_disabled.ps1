# cosmosdb_account_public_network_access_disabled
# PASS when publicNetworkAccess is Disabled or SecuredByPerimeter (missing/Enabled fails).
# Evaluation is done entirely by az's JMESPath query (one az call).
. (Join-Path $env:AZCC_LIB 'common.ps1')

Az-Json cosmosdb list --subscription $SUBSCRIPTION_ID --query @'
[].[
  (contains(['Disabled', 'SecuredByPerimeter'], publicNetworkAccess || '') && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['CosmosDB account ', name, ' ',
            (contains(['Disabled', 'SecuredByPerimeter'], publicNetworkAccess || '') && 'has public network access disabled.') || join('', ['does not have public network access disabled (current value: ', publicNetworkAccess || 'None', ').'])])
]
'@ | Emit-Rows
