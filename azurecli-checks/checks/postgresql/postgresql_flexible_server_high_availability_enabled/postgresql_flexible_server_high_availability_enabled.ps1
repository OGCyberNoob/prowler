# postgresql_flexible_server_high_availability_enabled
# PASS when highAvailability.mode is set and not Disabled (ZoneRedundant / SameZone).
. (Join-Path $env:AZCC_LIB 'common.ps1')

Az-Json postgres flexible-server list --subscription $SUBSCRIPTION_ID --query @'
[].[
  (highAvailability.mode != null && highAvailability.mode != 'Disabled' && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Flexible Postgresql server ', name,
            (highAvailability.mode != null && highAvailability.mode != 'Disabled' && ' has high availability enabled.')
            || ' does not have high availability enabled.'])
]
'@ | Emit-Rows
