# storage_account_key_access_disabled
# PASS when shared key access is disabled (allowSharedKeyAccess null counts as enabled).
# Evaluation is done entirely by az's JMESPath query.
. (Join-Path $env:AZCC_LIB 'common.ps1')

Az-Json storage account list --subscription $SUBSCRIPTION_ID --query @'
[].[
  ((allowSharedKeyAccess == `false`) && 'PASS') || 'FAIL',
  id, name, location,
  ((allowSharedKeyAccess == `false`) && join('', ['Storage account ', name, ' has shared key access disabled.'])) || join('', ['Storage account ', name, ' has shared key access enabled.'])
]
'@ | Emit-Rows
