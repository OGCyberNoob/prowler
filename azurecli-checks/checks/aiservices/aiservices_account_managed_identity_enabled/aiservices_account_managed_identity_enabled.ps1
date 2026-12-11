# aiservices_account_managed_identity_enabled
# PASS when identity.type is set and not None.
# Covers every Microsoft.CognitiveServices/accounts kind (Azure OpenAI,
# AI Foundry/AIServices, ...). Evaluation is done by az's JMESPath query.
. (Join-Path $env:AZCC_LIB 'common.ps1')

Az-Json cognitiveservices account list --subscription $SUBSCRIPTION_ID --query @'
[].[
  ((identity.type || 'None') != 'None' && (identity.type || 'none') != 'none' && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['AI services account ', name, ' (kind ', kind || '', ') ',
    ((identity.type || 'None') != 'None' && (identity.type || 'none') != 'none' && join('', ['has a managed identity (', identity.type, ').'])) || 'has no managed identity.'])
]
'@ | Emit-Rows
