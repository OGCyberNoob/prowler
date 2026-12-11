#!/usr/bin/env bash
# app_function_ensure_http_is_redirected_to_https
# Function apps (kind functionapp*): PASS when httpsOnly is true.
source "${AZCC_LIB:?}/common.sh"

arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Web/sites?api-version=2023-12-01" "value[?starts_with(kind || '', 'functionapp')].[
  (httpsOnly == \`true\` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['HTTP ', (httpsOnly == \`true\` && 'is') || 'is not', ' redirected to HTTPS for Function app \'', name, '\'.'])
]" | emit_rows
