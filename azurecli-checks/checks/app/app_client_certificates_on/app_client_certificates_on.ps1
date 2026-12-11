# app_client_certificates_on
# Web apps (kind app*): PASS when client certificates are enabled and mode is Required.
. (Join-Path $env:AZCC_LIB 'common.ps1')

Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.Web/sites?api-version=2023-12-01" @'
value[?starts_with(kind || 'app', 'app')].[
  (clientCertEnabled == `true` && clientCertMode == 'Required' && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Clients ', (clientCertEnabled == `true` && clientCertMode == 'Required' && 'are') || 'are not',
            ' required to present a certificate for app \'', name, '\'.'])
]
'@ | Emit-Rows
