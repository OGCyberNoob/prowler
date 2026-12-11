#!/usr/bin/env bash
# postgresql_flexible_server_public_network_access_disabled
# PASS when network.publicNetworkAccess is Disabled. Servers whose network
# profile has no publicNetworkAccess value produce no finding (as Prowler).
source "${AZCC_LIB:?}/common.sh"

az_tsv postgres flexible-server list --subscription "$SUBSCRIPTION_ID" --query "[?network.publicNetworkAccess != null].[
  (network.publicNetworkAccess == 'Disabled' && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Flexible Postgresql server ', name,
            (network.publicNetworkAccess == 'Disabled' && ' has public network access disabled.')
            || ' does not have public network access disabled.'])
]" | emit_rows
