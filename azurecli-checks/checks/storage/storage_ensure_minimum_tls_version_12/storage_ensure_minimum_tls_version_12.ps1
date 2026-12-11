# storage_ensure_minimum_tls_version_12
# PASS when minimumTlsVersion is exactly TLS1_2 (same strict comparison as Prowler).
# Evaluation is done entirely by az's JMESPath query.
. (Join-Path $env:AZCC_LIB 'common.ps1')

Az-Json storage account list --subscription $SUBSCRIPTION_ID --query @'
[].[
  ((minimumTlsVersion == 'TLS1_2') && 'PASS') || 'FAIL',
  id, name, location,
  ((minimumTlsVersion == 'TLS1_2') && join('', ['Storage account ', name, ' has TLS version set to 1.2.'])) || join('', ['Storage account ', name, ' does not have TLS version set to 1.2.'])
]
'@ | Emit-Rows
