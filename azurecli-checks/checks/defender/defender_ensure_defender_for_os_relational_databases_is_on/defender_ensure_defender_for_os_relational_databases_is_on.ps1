# defender_ensure_defender_for_os_relational_databases_is_on
# PASS when the OpenSourceRelationalDatabases Defender plan is on the Standard tier. No finding when the
# plan is not returned by the pricings API (same as Prowler).
. (Join-Path $env:AZCC_LIB 'common.ps1')

Az-Json security pricing list --subscription $SUBSCRIPTION_ID --query @'
value[?name=='OpenSourceRelationalDatabases'].[
  (pricingTier == 'Standard' && 'PASS') || 'FAIL',
  id, 'Defender plan Open-Source Relational Databases', 'global',
  join('', ['Defender plan Defender for Open-Source Relational Databases is set to ',
            (pricingTier == 'Standard' && 'ON (pricing tier standard).') || 'OFF (pricing tier not standard).'])
]
'@ | Emit-Rows
