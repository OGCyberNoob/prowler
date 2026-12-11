# defender_ensure_defender_cspm_is_on
# PASS when the CloudPosture Defender plan is on the Standard tier. No finding when the
# plan is not returned by the pricings API (same as Prowler).
. (Join-Path $env:AZCC_LIB 'common.ps1')

Az-Json security pricing list --subscription $SUBSCRIPTION_ID --query @'
value[?name=='CloudPosture'].[
  (pricingTier == 'Standard' && 'PASS') || 'FAIL',
  id, 'Defender plan CSPM', 'global',
  join('', ['Defender plan CSPM is set to ',
            (pricingTier == 'Standard' && 'ON (pricing tier standard).') || 'OFF (pricing tier not standard).'])
]
'@ | Emit-Rows
