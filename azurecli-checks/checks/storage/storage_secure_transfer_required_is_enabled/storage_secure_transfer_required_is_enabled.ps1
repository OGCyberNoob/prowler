# storage_secure_transfer_required_is_enabled
# PASS when the storage account only accepts HTTPS (enableHttpsTrafficOnly).
# Evaluation is done entirely by az's JMESPath query.
. (Join-Path $env:AZCC_LIB 'common.ps1')

Az-Json storage account list --subscription $SUBSCRIPTION_ID --query @'
[].[
  (enableHttpsTrafficOnly == `true` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Storage account ', name, ' has secure transfer required ',
            (enableHttpsTrafficOnly == `true` && 'enabled') || 'disabled', '.'])
]
'@ | Emit-Rows
