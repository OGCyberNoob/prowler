#!/usr/bin/env bash
# mysql_flexible_server_high_availability_enabled
# PASS when highAvailability.mode is set and not Disabled (ZoneRedundant / SameZone).
source "${AZCC_LIB:?}/common.sh"

az_tsv mysql flexible-server list --subscription "$SUBSCRIPTION_ID" --query "[].[
  (highAvailability.mode != null && highAvailability.mode != 'Disabled' && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['High availability is ',
            (highAvailability.mode != null && highAvailability.mode != 'Disabled' && 'enabled') || 'disabled',
            ' for server ', name, '.'])
]" | emit_rows
