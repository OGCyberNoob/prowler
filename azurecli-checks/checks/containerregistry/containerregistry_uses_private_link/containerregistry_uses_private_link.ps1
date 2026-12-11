# containerregistry_uses_private_link
# PASS when the registry has at least one private endpoint connection.
. (Join-Path $env:AZCC_LIB 'common.ps1')

Az-Json acr list --subscription $SUBSCRIPTION_ID --query @'
[].[
  (length(privateEndpointConnections || `[]`) > `0` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Container Registry ', name, ' ',
            (length(privateEndpointConnections || `[]`) > `0` && 'uses') || 'does not use',
            ' a private link.'])
]
'@ | Emit-Rows
