# storage_account_public_network_access_disabled
# PASS when publicNetworkAccess is Disabled.
# Evaluation is done entirely by az's JMESPath query.
. (Join-Path $env:AZCC_LIB 'common.ps1')

Az-Json storage account list --subscription $SUBSCRIPTION_ID --query @'
[].[
  ((publicNetworkAccess == 'Disabled') && 'PASS') || 'FAIL',
  id, name, location,
  ((publicNetworkAccess == 'Disabled') && join('', ['Storage account ', name, ' has public network access disabled.'])) || join('', ['Storage account ', name, ' has public network access enabled.'])
]
'@ | Emit-Rows
