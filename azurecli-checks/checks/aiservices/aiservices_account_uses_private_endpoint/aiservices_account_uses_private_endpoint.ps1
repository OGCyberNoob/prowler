# aiservices_account_uses_private_endpoint
# PASS when at least one private endpoint connection is Approved.
# Covers every Microsoft.CognitiveServices/accounts kind (Azure OpenAI,
# AI Foundry/AIServices, ...). Evaluation is done by az's JMESPath query.
. (Join-Path $env:AZCC_LIB 'common.ps1')

Az-Json cognitiveservices account list --subscription $SUBSCRIPTION_ID --query @'
[].[
  (length((properties.privateEndpointConnections || `[]`)[?contains(['Approved', 'approved', 'APPROVED'], properties.privateLinkServiceConnectionState.status || '')]) > `0` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['AI services account ', name, ' (kind ', kind || '', ') ',
    (length((properties.privateEndpointConnections || `[]`)[?contains(['Approved', 'approved', 'APPROVED'], properties.privateLinkServiceConnectionState.status || '')]) > `0` && 'has an approved private endpoint connection.') || 'has no approved private endpoint connection.'])
]
'@ | Emit-Rows
