# storage_default_to_entra_authorization_enabled
# PASS when defaultToOAuthAuthentication is true (null counts as disabled).
# Evaluation is done entirely by az's JMESPath query.
. (Join-Path $env:AZCC_LIB 'common.ps1')

Az-Json storage account list --subscription $SUBSCRIPTION_ID --query @'
[].[
  ((defaultToOAuthAuthentication == `true`) && 'PASS') || 'FAIL',
  id, name, location,
  ((defaultToOAuthAuthentication == `true`) && join('', ['Default to Microsoft Entra authorization is enabled for storage account ', name, '.'])) || join('', ['Default to Microsoft Entra authorization is not enabled for storage account ', name, '.'])
]
'@ | Emit-Rows
