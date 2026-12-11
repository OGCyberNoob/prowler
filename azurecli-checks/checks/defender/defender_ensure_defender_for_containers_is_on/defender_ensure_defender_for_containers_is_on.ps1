# defender_ensure_defender_for_containers_is_on
# PASS when the Containers Defender plan is on the Standard tier. No finding when the
# plan is not returned by the pricings API (same as Prowler).
. (Join-Path $env:AZCC_LIB 'common.ps1')

Az-Json security pricing list --subscription $SUBSCRIPTION_ID --query @'
value[?name=='Containers'].[
  (pricingTier == 'Standard' && 'PASS') || 'FAIL',
  id, 'Containers', 'global',
  join('', ['Defender plan Defender for Containers is set to ',
            (pricingTier == 'Standard' && 'ON (pricing tier standard).') || 'OFF (pricing tier not standard).'])
]
'@ | Emit-Rows
