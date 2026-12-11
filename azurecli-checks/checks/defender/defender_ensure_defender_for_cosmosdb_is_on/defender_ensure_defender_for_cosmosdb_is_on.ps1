# defender_ensure_defender_for_cosmosdb_is_on
# PASS when the CosmosDbs Defender plan is on the Standard tier. No finding when the
# plan is not returned by the pricings API (same as Prowler).
. (Join-Path $env:AZCC_LIB 'common.ps1')

Az-Json security pricing list --subscription $SUBSCRIPTION_ID --query @'
value[?name=='CosmosDbs'].[
  (pricingTier == 'Standard' && 'PASS') || 'FAIL',
  id, 'Defender plan Cosmos DB', 'global',
  join('', ['Defender plan Defender for Cosmos DB is set to ',
            (pricingTier == 'Standard' && 'ON (pricing tier standard).') || 'OFF (pricing tier not standard).'])
]
'@ | Emit-Rows
