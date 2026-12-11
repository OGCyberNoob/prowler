# aiservices_account_encrypted_with_cmk
# PASS when encryption.keySource is Microsoft.KeyVault (unset = Microsoft-managed).
# Covers every Microsoft.CognitiveServices/accounts kind (Azure OpenAI,
# AI Foundry/AIServices, ...). Evaluation is done by az's JMESPath query.
. (Join-Path $env:AZCC_LIB 'common.ps1')

Az-Json cognitiveservices account list --subscription $SUBSCRIPTION_ID --query @'
[].[
  (contains(['Microsoft.KeyVault', 'microsoft.keyvault'], properties.encryption.keySource || '') && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['AI services account ', name, ' (kind ', kind || '', ') ',
    (contains(['Microsoft.KeyVault', 'microsoft.keyvault'], properties.encryption.keySource || '') && ((properties.encryption.keyVaultProperties.keyName && join('', ['is encrypted with customer-managed key ', properties.encryption.keyVaultProperties.keyName, '.'])) || 'is encrypted with a customer-managed key from Azure Key Vault.')) || 'is encrypted with a Microsoft-managed key.'])
]
'@ | Emit-Rows
