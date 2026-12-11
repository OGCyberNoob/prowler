#!/usr/bin/env bash
# app_function_identity_is_configured
# Function apps: PASS when a managed identity is configured.
source "${AZCC_LIB:?}/common.sh"

arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Web/sites?api-version=2023-12-01" "value[?starts_with(kind || '', 'functionapp')].[
  (identity.type != null && identity.type != 'None' && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Function ', name, ' ', (identity.type != null && identity.type != 'None' && join('', ['has a ', identity.type, ' identity enabled.'])) || 'does not have a managed identity enabled.'])
]" | emit_rows
