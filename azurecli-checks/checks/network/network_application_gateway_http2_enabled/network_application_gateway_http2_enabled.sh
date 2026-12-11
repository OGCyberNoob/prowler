#!/usr/bin/env bash
# network_application_gateway_http2_enabled
# PASS when the Application Gateway has HTTP/2 enabled (enableHttp2).
# If the gateways cannot be listed the check errors (Prowler: MANUAL).
source "${AZCC_LIB:?}/common.sh"

az_tsv network application-gateway list --subscription "$SUBSCRIPTION_ID" --query "[].[
  (enableHttp2 == \`true\` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Application Gateway ', name, ' ',
            (enableHttp2 == \`true\` && 'has HTTP/2 enabled.') || 'does not have HTTP/2 enabled.'])
]" | emit_rows
