# storage_infrastructure_encryption_is_enabled
# PASS when encryption.requireInfrastructureEncryption is true.
# Evaluation is done entirely by az's JMESPath query.
. (Join-Path $env:AZCC_LIB 'common.ps1')

Az-Json storage account list --subscription $SUBSCRIPTION_ID --query @'
[].[
  ((encryption.requireInfrastructureEncryption == `true`) && 'PASS') || 'FAIL',
  id, name, location,
  ((encryption.requireInfrastructureEncryption == `true`) && join('', ['Storage account ', name, ' has infrastructure encryption enabled.'])) || join('', ['Storage account ', name, ' has infrastructure encryption disabled.'])
]
'@ | Emit-Rows
