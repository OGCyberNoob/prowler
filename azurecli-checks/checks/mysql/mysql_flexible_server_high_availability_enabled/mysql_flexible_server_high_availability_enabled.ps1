# mysql_flexible_server_high_availability_enabled
# PASS when highAvailability.mode is set and not Disabled (ZoneRedundant / SameZone).
. (Join-Path $env:AZCC_LIB 'common.ps1')

$q = @'
[].[
  (highAvailability.mode != null && highAvailability.mode != 'Disabled' && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['High availability is ',
            (highAvailability.mode != null && highAvailability.mode != 'Disabled' && 'enabled') || 'disabled',
            ' for server ', name, '.'])
]
'@
Az-Json mysql flexible-server list --subscription $SUBSCRIPTION_ID --query $q | Emit-Rows
