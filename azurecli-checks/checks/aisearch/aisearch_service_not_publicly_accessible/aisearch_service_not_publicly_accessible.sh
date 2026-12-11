#!/usr/bin/env bash
# aisearch_service_not_publicly_accessible
# PASS when the AI Search service has publicNetworkAccess disabled. Uses ARM
# because `az search service list` requires a resource group.
# (Newer API versions return "disabled" in lower case: compared case-insensitively.)
source "${AZCC_LIB:?}/common.sh"

arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Search/searchServices?api-version=2023-11-01" "value[].[
  ((properties.publicNetworkAccess == 'Disabled' || properties.publicNetworkAccess == 'disabled') && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['AISearch Service ', name, ' ',
            ((properties.publicNetworkAccess == 'Disabled' || properties.publicNetworkAccess == 'disabled') && 'does not allows public access.') || 'allows public access.'])
]" | emit_rows
