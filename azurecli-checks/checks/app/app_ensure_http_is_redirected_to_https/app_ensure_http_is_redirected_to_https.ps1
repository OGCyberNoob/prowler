# app_ensure_http_is_redirected_to_https
# Web apps (kind app*): PASS when httpsOnly is true.
. (Join-Path $env:AZCC_LIB 'common.ps1')

Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.Web/sites?api-version=2023-12-01" @'
value[?starts_with(kind || 'app', 'app')].[
  (httpsOnly == `true` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['HTTP ', (httpsOnly == `true` && 'is') || 'is not', ' redirected to HTTPS for app \'', name, '\'.'])
]
'@ | Emit-Rows
