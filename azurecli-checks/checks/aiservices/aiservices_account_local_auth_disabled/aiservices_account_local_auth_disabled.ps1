# aiservices_account_local_auth_disabled
# PASS when properties.disableLocalAuth is true (unset = keys allowed).
# Covers every Microsoft.CognitiveServices/accounts kind (Azure OpenAI,
# AI Foundry/AIServices, ...). Evaluation is done by az's JMESPath query.
. (Join-Path $env:AZCC_LIB 'common.ps1')

Az-Json cognitiveservices account list --subscription $SUBSCRIPTION_ID --query @'
[].[
  (properties.disableLocalAuth == `true` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['AI services account ', name, ' (kind ', kind || '', ') ',
    (properties.disableLocalAuth == `true` && 'has local (API key) authentication disabled and requires Microsoft Entra ID.') || 'allows local (API key) authentication.'])
]
'@ | Emit-Rows
