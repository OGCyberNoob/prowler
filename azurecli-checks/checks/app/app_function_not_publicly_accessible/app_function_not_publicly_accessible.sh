#!/usr/bin/env bash
# app_function_not_publicly_accessible
# Function apps: PASS when publicNetworkAccess is Disabled.
source "${AZCC_LIB:?}/common.sh"

arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Web/sites?api-version=2023-12-01" "value[?starts_with(kind || '', 'functionapp')].[
  (publicNetworkAccess == 'Disabled' && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Function ', name, ' ', (publicNetworkAccess == 'Disabled' && 'is not') || 'is', ' publicly accessible.'])
]" | emit_rows
