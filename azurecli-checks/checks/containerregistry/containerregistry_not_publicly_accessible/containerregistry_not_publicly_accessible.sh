#!/usr/bin/env bash
# containerregistry_not_publicly_accessible
# PASS only when publicNetworkAccess is explicitly "Disabled" (Prowler treats
# a missing value as Enabled).
source "${AZCC_LIB:?}/common.sh"

az_tsv acr list --subscription "$SUBSCRIPTION_ID" --query "[].[
  (publicNetworkAccess == 'Disabled' && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Container Registry ', name, ' ',
            (publicNetworkAccess == 'Disabled' && 'does not allow') || 'allows',
            ' unrestricted network access.'])
]" | emit_rows
