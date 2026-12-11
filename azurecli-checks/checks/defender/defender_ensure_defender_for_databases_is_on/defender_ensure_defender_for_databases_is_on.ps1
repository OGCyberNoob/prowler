# defender_ensure_defender_for_databases_is_on
# "Defender for Databases" = SqlServers + SqlServerVirtualMachines +
# OpenSourceRelationalDatabases + CosmosDbs plans. Evaluated only when all four
# plans are returned (same as Prowler); PASS when all are on the Standard tier.
# The finding is reported on the SqlServers pricing resource.
. (Join-Path $env:AZCC_LIB 'common.ps1')

Az-Json security pricing list --subscription $SUBSCRIPTION_ID --query @'
value[?contains(['SqlServers','SqlServerVirtualMachines','OpenSourceRelationalDatabases','CosmosDbs'], name)] | [[
  (length(@) == `4` && ((length([?pricingTier != 'Standard']) == `0` && 'PASS') || 'FAIL')) || 'SKIP',
  [?name=='SqlServers'].id | [0],
  'SqlServers', 'global',
  join('', ['Defender plan Defender for Databases is set to ',
            (length([?pricingTier != 'Standard']) == `0` && 'ON (pricing tier standard).') || 'OFF (pricing tier not standard).'])
]] | [?[0] != 'SKIP']
'@ | Emit-Rows
