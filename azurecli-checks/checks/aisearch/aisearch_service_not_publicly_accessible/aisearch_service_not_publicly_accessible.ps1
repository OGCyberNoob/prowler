# aisearch_service_not_publicly_accessible
# PASS when the AI Search service has publicNetworkAccess disabled. Uses ARM
# because `az search service list` requires a resource group.
# (Newer API versions return "disabled" in lower case: compared case-insensitively.)
. (Join-Path $env:AZCC_LIB 'common.ps1')

Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.Search/searchServices?api-version=2023-11-01" @'
value[].[
  ((properties.publicNetworkAccess == 'Disabled' || properties.publicNetworkAccess == 'disabled') && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['AISearch Service ', name, ' ',
            ((properties.publicNetworkAccess == 'Disabled' || properties.publicNetworkAccess == 'disabled') && 'does not allows public access.') || 'allows public access.'])
]
'@ | Emit-Rows
