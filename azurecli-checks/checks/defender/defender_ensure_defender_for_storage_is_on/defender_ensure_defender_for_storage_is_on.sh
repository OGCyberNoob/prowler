#!/usr/bin/env bash
# defender_ensure_defender_for_storage_is_on
# PASS when the StorageAccounts Defender plan is on the Standard tier.
source "${AZCC_LIB:?}/common.sh"

az_tsv security pricing list --subscription "$SUBSCRIPTION_ID" --query "value[?name=='StorageAccounts'].[
  (pricingTier == 'Standard' && 'PASS') || 'FAIL',
  id, 'Defender plan Storage Accounts', 'global',
  join('', ['Defender plan Defender for Storage Accounts is set to ',
            (pricingTier == 'Standard' && 'ON (pricing tier standard).') || 'OFF (pricing tier not standard).'])
]" | emit_rows
