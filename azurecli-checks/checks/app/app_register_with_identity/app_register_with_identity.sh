#!/usr/bin/env bash
# app_register_with_identity
# Web apps (kind app*): PASS when a managed identity (system or user assigned) is configured.
source "${AZCC_LIB:?}/common.sh"

arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Web/sites?api-version=2023-12-01" "value[?starts_with(kind || 'app', 'app')].[
  (identity.type != null && identity.type != 'None' && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['App \'', name, '\' ', (identity.type != null && identity.type != 'None' && 'has') || 'does not have', ' an identity configured.'])
]" | emit_rows
