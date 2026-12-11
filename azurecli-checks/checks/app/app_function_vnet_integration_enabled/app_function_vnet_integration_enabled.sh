#!/usr/bin/env bash
# app_function_vnet_integration_enabled
# Function apps: PASS when virtual network integration (virtualNetworkSubnetId) is set.
source "${AZCC_LIB:?}/common.sh"

arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Web/sites?api-version=2023-12-01" "value[?starts_with(kind || '', 'functionapp')].[
  (virtualNetworkSubnetId && 'PASS') || 'FAIL',
  id, name, location,
  (virtualNetworkSubnetId && join('', ['Function ', name, ' has Virtual Network integration enabled with subnet \'', virtualNetworkSubnetId, '\' enabled.'])) || join('', ['Function ', name, ' does not have virtual network integration enabled.'])
]" | emit_rows
