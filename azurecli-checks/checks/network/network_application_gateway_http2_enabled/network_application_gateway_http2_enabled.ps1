# network_application_gateway_http2_enabled
# PASS when the Application Gateway has HTTP/2 enabled (enableHttp2).
# If the gateways cannot be listed the check errors (Prowler: MANUAL).
. (Join-Path $env:AZCC_LIB 'common.ps1')

Az-Json network application-gateway list --subscription $SUBSCRIPTION_ID --query @'
[].[
  (enableHttp2 == `true` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Application Gateway ', name, ' ',
            (enableHttp2 == `true` && 'has HTTP/2 enabled.') || 'does not have HTTP/2 enabled.'])
]
'@ | Emit-Rows
